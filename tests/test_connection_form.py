"""核对双端表单最终生成的部署任务。所有节点与端口均为临时库记录。"""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest
from sqlalchemy import select

from http_fixtures import browser as browser, register
from link42_api import database, main, models, schemas
from link42_api.managed_deployment import endpoint_points_to_node
from link42_common.connection_types import WIREGUARD_TASKS as WG
from test_managed_link_lifecycle import db as db, options, queue

CREATE = "/api/nodes/1/wireguard/managed-links"


def direct(**settings):
    return {
        "local_interface_name": "wg1", "peer_interface_name": "wg2",
        "local_tunnel_ips": ["10.0.0.1/32"], "peer_tunnel_ips": ["10.0.0.2/32"],
        "local_endpoint_host": "192.0.2.1", "peer_endpoint_host": "[2001:db8::2]", **settings,
    }


def setup_pair(browser):
    register(browser, "first")
    register(browser, "second", "2001:db8::2")


def test_auto_ports_are_persisted_and_rendered_in_both_directions(browser):
    setup_pair(browser)
    with database.SessionLocal.begin() as session:
        session.add_all([
            models.WireGuardInterface(node_id=1, name="other", listen_port=51820),
            models.WireGuardInterface(node_id=1, name="custom", extras={"custom_config": "ListenPort = 51821"}),
            models.PortInventoryEntry(node_id=1, protocol="UDP", port=51822),
            models.PortInventoryEntry(node_id=1, protocol="TCP", port=51823),
            models.PortInventorySetting(node_id=2, range_start=58000, range_end=58002),
            models.WireGuardInterface(node_id=2, name="proxy", extras={
                "middleware": {"type": "udp2raw", "enabled": True, "server_side": "peer",
                               "client_listen_port": 58000, "server_listen_port": 58001, "raw_mode": "udp"},
                "managed_endpoint": {"host": "2001:db8::2", "port": None},
            }),
        ])
    result = browser.post(CREATE, json=direct(peer_node_id=2)).raise_for_status().json()
    left, right = result["local_interface"], result["peer_interface"]
    assert (left["listen_port"], right["listen_port"]) == (51823, 58001)
    assert (left["primary_peer_endpoint_port"], right["primary_peer_endpoint_port"]) == (58001, 51823)
    path = f"/api/wireguard/configs/{left['id']}/managed-link"
    result = browser.patch(path, json=direct()).raise_for_status().json()
    assert result["local_interface"]["listen_port"] == 51823
    assert result["peer_interface"]["listen_port"] == 58001
    assert result["local_endpoint_port"] is result["peer_endpoint_port"] is None
    with database.SessionLocal() as session:
        config = {node: queue(session, node)[WG.apply_config].payload["config"] for node in (1, 2)}
    assert "ListenPort = 51823" in config[1] and "Endpoint = [2001:db8::2]:58001" in config[1]
    assert "ListenPort = 58001" in config[2] and "Endpoint = 192.0.2.1:51823" in config[2]


def test_automatic_range_exhaustion_leaves_no_partial_configuration(browser):
    setup_pair(browser)
    ledger = "/api/nodes/2/port-inventory"
    browser.put(ledger + "/range", json={"range_start": 52000, "range_end": 52000}).raise_for_status()
    browser.post(ledger + "/entries", json={"port": 52000, "protocol": "UDP"}).raise_for_status()
    failed = browser.post(CREATE, json=direct(peer_node_id=2))
    assert failed.status_code == 409 and failed.json()["detail"] == "no available WireGuard listen port"
    with database.SessionLocal() as session:
        assert session.scalar(select(models.WireGuardInterface.id)) is None
        assert session.scalar(select(models.AgentTask.id)) is None
    # 手动配置不受台账范围约束。
    result = browser.post(CREATE, json=direct(peer_node_id=2, peer_listen_port=53002)).raise_for_status()
    assert result.json()["local_interface"]["listen_port"] is None


def test_concurrent_creations_allocate_separate_listeners(browser):
    setup_pair(browser)
    ready = Barrier(2)

    def create(index):
        fields = direct(peer_node_id=2, local_interface_name=f"a{index}", peer_interface_name=f"b{index}")
        with database.SessionLocal() as session:
            ready.wait(timeout=5)
            result = main.create_managed_link(1, schemas.ManagedLinkCreate(**fields), session)
            return result.local_interface.listen_port, result.peer_interface.listen_port

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert set(pool.map(create, [1, 2])) == {(51820, 51820), (51821, 51821)}


@pytest.mark.parametrize(("fields", "listen", "remote_listen", "expected"), [
    ({"local_endpoint_host": None}, None, 51820, 51820),
    ({"local_endpoint_host": None, "local_listen_port": 51001}, 51001, 51820, 51820),
    ({"peer_listen_port": 51002}, None, 51002, 51002),
    ({"peer_endpoint_port": 62002}, None, None, 62002),
    ({"peer_listen_port": 51002, "peer_endpoint_port": 62002}, None, 51002, 62002),
    ({"peer_interface_custom_config": "ListenPort = 55002 # existing"}, None, 55002, 55002),
])
def test_direct_passive_and_forwarded_ports(db, fields, listen, remote_listen, expected):
    submitted = schemas.ManagedLinkCreate(peer_node_id=2, **direct(**fields))
    result = main.create_managed_link(1, submitted, db)
    assert submitted.peer_listen_port == fields.get("peer_listen_port")
    assert result.local_interface.listen_port == listen
    assert result.local_interface.primary_peer_endpoint_port == expected
    assert result.peer_interface.primary_peer_endpoint_port is None
    assert result.peer_interface.primary_peer_endpoint_host is None
    config = queue(db, 1)[WG.apply_config].payload["config"]
    assert f"Endpoint = [2001:db8::2]:{expected}" in config
    reverse = queue(db, 2)[WG.apply_config].payload["config"]
    assert "Endpoint =" not in reverse
    if remote_listen is None:
        assert "ListenPort =" not in reverse
    else:
        assert reverse.count("ListenPort =") == 1 and f"ListenPort = {remote_listen}" in reverse


def test_advanced_endpoint_is_not_overridden_by_automatic_defaults(db):
    custom = "Endpoint = [2001:db8::3]:61001"
    payload = schemas.ManagedLinkCreate(peer_node_id=2, **direct(
        local_peer_custom_config=custom, peer_interface_custom_config="PostUp = echo ready",
    ))
    result = main.create_managed_link(1, payload, db)
    assert result.local_interface.listen_port is result.peer_interface.listen_port is None
    config = queue(db, 1)[WG.apply_config].payload["config"]
    assert custom in config and config.count("Endpoint =") == 1
    assert "PostUp = echo ready" in queue(db, 2)[WG.apply_config].payload["config"]


def test_proxy_respects_its_direction_and_reverting_to_direct_allocates_ports(db):
    fields = {**options("udp2raw"), "local_listen_port": None, "local_endpoint_port": None, "peer_endpoint_port": None}
    result = main.create_managed_link(1, schemas.ManagedLinkCreate(peer_node_id=2, **fields), db)
    assert result.local_interface.listen_port is None
    assert result.local_interface.primary_peer_endpoint_host == "127.0.0.1"
    result = main.update_managed_link(result.local_interface.id, schemas.ManagedLinkUpdate(**direct()), db)
    assert result["middleware"] is None
    assert result["local_peer"].endpoint_port == 51002
    assert result["peer_peer"].endpoint_port == 51820


@pytest.mark.parametrize(("registered", "imported", "matches"), [
    ("2001:DB8:0:0::1", "[2001:db8::1]", True),
    ("[fe80:0::1%ethA]", "fe80::1%ethA", True),
    ("[fe80:0::1%ethA]", "fe80::1%etha", False),
    ("GATE.example.", "gate.EXAMPLE", True),
    ("192.0.2.1", "::ffff:192.0.2.1", False),
])
def test_import_identity_matches_browser_rules(registered, imported, matches):
    node = models.Node(endpoint_ips=[registered])
    assert endpoint_points_to_node(imported, node) is matches
