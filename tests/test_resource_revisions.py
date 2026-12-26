"""多管理员同时操作与 SQLite 主键复用。所有写入均通过实际 HTTP 处理链。"""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import func, select

from http_fixtures import browser as browser, register
from link42_api import database, main, models
from link42_common.time import utc_now
from test_connection_paths import manual
from test_import_paths import candidate, observe, scan
from test_managed_link_lifecycle import options

HEADER = "X-Link42-Revision"
INPUT = "X-Link42-If-Revision"
NODE = "/api/nodes/1"
WG = "/api/wireguard/configs/1"
CONFIGS = NODE + "/wireguard/configs"
MANAGED = WG + "/managed-link"
NEW_LINK = NODE + "/wireguard/managed-links"


def bound(response):
    response.raise_for_status()
    version = response.headers[HEADER]
    assert len(version) == 64 and bytes.fromhex(version)
    return {INPUT: version}


def stale(response):
    assert response.status_code == 412
    assert response.json() == {"detail": "resource revision changed"}


def test_config_peer_and_empty_peer_share_one_version_including_secrets(browser):
    register(browser)
    created = browser.post(CONFIGS, json={"name": "wg0", "private_key": "first-key"})
    version = bound(created)
    assert created.json()["revision"] == version[INPUT]
    assert not created.json()["node_config_owned"]
    peer = browser.get(WG + "/peer")
    assert peer.json() is None and bound(peer) == version
    assert bound(browser.get(WG)) == version
    assert browser.get(CONFIGS).json()[0]["revision"] == version[INPUT]
    changed = browser.patch(WG, headers=version, json={"name": "wg0", "private_key": "second-key"})
    newer = bound(changed)
    assert newer != version and "second-key" not in changed.text
    for endpoint in ("/start", "/stop", "/refresh-deployed", "/plan-apply"):
        stale(browser.post(WG + endpoint, headers=version))
    stale(browser.delete(WG, headers=version))
    peer_data = {"public_key": "peer", "preshared_key": "first-shared"}
    stale(browser.put(WG + "/peer", json=peer_data, headers=version))
    saved = browser.put(WG + "/peer", json=peer_data, headers=newer)
    current = bound(saved)
    assert "first-shared" not in saved.text and current == bound(browser.get(WG)) != newer
    stale(browser.delete(WG + "/peer", headers=newer))
    rotated = browser.put(WG + "/peer", json={**peer_data, "preshared_key": "second-shared"}, headers=current)
    assert bound(rotated) != current
    stale(browser.patch(WG, headers=current, json={"name": "copy"}))
    assert browser.get(WG).json()["name"] == "wg0"
    removed = browser.delete(WG + "/peer", headers=bound(rotated))
    assert bound(removed) == bound(browser.get(WG + "/peer")) == newer
    with database.SessionLocal() as db:
        assert db.scalar(select(func.count(models.AgentTask.id))) == 0
        assert db.scalar(select(func.count(models.ChangePlan.id))) == 0


@pytest.mark.parametrize("resource", ["node", "wireguard", "gre"])
def test_identical_recreated_object_does_not_inherit_old_confirmation(browser, resource):
    register(browser)
    if resource == "node":
        def create():
            return browser.post("/api/nodes", json={"name": "node", "endpoint_ips": ["192.0.2.1"]})
        path = NODE
    elif resource == "wireguard":
        def create():
            return browser.post(CONFIGS, json={"name": "test"})
        create().raise_for_status()
        path = WG
    else:
        def create():
            return browser.post(NODE + "/connections/manual", json=manual())
        create().raise_for_status()
        path = "/api/connections/gre:1"
    old = browser.get(path).json()["revision"]
    browser.delete(path, headers={INPUT: old}).raise_for_status()
    if resource == "gre":
        # 确认原实例下达的清理完成后才能重用同名设备。
        with database.SessionLocal.begin() as db:
            from link42_api.task_lifecycle import apply_task_outcome
            for task in db.scalars(select(models.AgentTask).where(models.AgentTask.status == "pending")):
                task.status = "succeeded"
                db.flush()
                apply_task_outcome(db, task)
    create().raise_for_status()
    assert browser.get(path).json()["revision"] != old
    stale(browser.delete(path, headers={INPUT: old}))
    if resource == "node":
        stale(browser.post(path + "/rotate-agent-token", headers={INPUT: old}))
        stale(browser.patch(path, headers={INPUT: old}, json={"region": "new"}))
    browser.get(path).raise_for_status()


def test_node_version_ignores_heartbeat_and_drag_but_changes_on_token_rotation(browser):
    register(browser)
    before = browser.get(NODE).json()["revision"]
    with database.SessionLocal.begin() as db:
        node = db.get(models.Node, 1)
        node.last_seen_at = utc_now()
        node.topology_x, node.topology_y = 150, 300
    assert browser.get("/api/nodes").json()[0]["revision"] == before
    result = browser.post(NODE + "/rotate-agent-token", headers={INPUT: before}).raise_for_status().json()
    assert result["node"]["revision"] != before
    stale(browser.post(NODE + "/rotate-agent-token", headers={INPUT: before}))
    stale(browser.post(NODE + "/agent/upgrade", headers={INPUT: before}, json={}))
    stale(browser.post(NODE + "/middleware/mimic/install", headers={INPUT: before}))
    stale(browser.delete(NODE, headers={INPUT: before}))
    updated = browser.patch(NODE, json={"internal_ipv4s": ["10.42.1.2/32"]}, headers={INPUT: result["node"]["revision"]})
    assert updated.json()["revision"] != result["node"]["revision"]
    assert updated.json()["revision"] == browser.get(NODE).json()["revision"]


def test_two_editors_cannot_both_commit_a_patch_against_one_revision(browser):
    register(browser)
    baseline = bound(browser.post(CONFIGS, json={"name": "one"}))
    gate = Barrier(2)

    def edit(name):
        gate.wait(timeout=5)
        return browser.patch(WG, json={"name": name}, headers=baseline)

    with ThreadPoolExecutor(max_workers=2) as group:
        results = list(group.map(edit, ["left", "right"]))
    assert sorted(row.status_code for row in results) == [200, 412]
    winner = next(row for row in results if row.status_code == 200)
    current = browser.get(WG)
    assert current.json()["name"] == winner.json()["name"]
    assert bound(current) == bound(winner)


def test_managed_revision_detects_password_only_edit_from_opposite_side(browser):
    for i in (1, 2):
        register(browser, "node"+str(i), f"192.0.2.{i}")

    def payload(reverse=False, password="one"):
        body = options("udp2raw", reverse=reverse, password=password)
        body["udp2raw"] = body["udp2raw"].model_dump()
        return body

    browser.post(NEW_LINK, json={**payload(), "peer_node_id": 2}).raise_for_status()
    right = "/api/wireguard/configs/2/managed-link"
    first = bound(browser.get(MANAGED))
    peer = bound(browser.get(right))
    assert first != peer
    with database.SessionLocal.begin() as db:
        db.get(models.WireGuardInterface, 2).runtime_status = "running"
    assert bound(browser.get(MANAGED)) == first
    result = browser.patch(right, headers=peer, json=payload(True, "new-secret"))
    assert bound(result) != peer and "new-secret" not in result.text
    assert bound(result) == bound(browser.get(right))
    stale(browser.patch(MANAGED, headers=first, json=payload(password=None)))
    stale(browser.delete(MANAGED, headers=first, params={"delete_node_config": "true"}))
    stale(browser.post(MANAGED + "/stop", headers=first))
    assert browser.get(MANAGED).json()["middleware"]["has_password"]
    with database.SessionLocal() as db:
        assert db.get(models.WireGuardInterface, 1).extras["middleware"]["password"] == "new-secret"


def test_observed_record_removal_and_takeover_require_the_original_instance(browser):
    agent = register(browser, capabilities=["wg_quick_import"])
    register(browser, "right", "2001:db8::2")
    record, = scan(browser, agent, candidate())
    observe(browser, record).raise_for_status()
    original = bound(browser.get(WG))
    browser.delete(WG, headers=original).raise_for_status()
    observe(browser, record).raise_for_status()
    current = bound(browser.get(WG))
    assert current != original
    stale(browser.post(WG + "/take-over", headers=original))
    body = {**options(), "peer_node_id": 2, "replace_local_interface_id": 1}
    stale(browser.post(NEW_LINK, headers={INPUT: original[INPUT] + ".-"}, json=body))
    assert browser.get(WG).json()["managed"] is False
    browser.post(WG + "/take-over", headers=current).raise_for_status()
    stale(browser.delete(WG, headers=current))
    assert browser.get(WG).json()["managed"] is True


def test_gre_edit_revision_binds_both_control_and_update_operations(browser):
    register(browser)
    record = browser.post(NODE + "/connections/manual", json=manual()).raise_for_status().json()
    path = "/api/connections/" + record["connection_ref"]
    initial = bound(browser.get(path))
    assert record["revision"] == initial[INPUT]
    assert browser.get(NODE + "/connections").json()[0]["revision"] == initial[INPUT]
    with database.SessionLocal.begin() as db:
        target = db.get(models.ConnectionEndpoint, 1)
        target.runtime_status = "failed"
        target.extras = {**target.extras, "last_error": "state only"}
    assert bound(browser.get(path)) == initial
    response = browser.patch(path + "/manual", headers=initial, json=manual(ttl=39)).raise_for_status()
    assert response.json()["revision"] == bound(browser.get(path))[INPUT] != initial[INPUT]
    stale(browser.patch(path + "/manual", headers=initial, json=manual(ttl=47)))
    stale(browser.delete(path, headers=initial))
    for action in ("start", "stop", "refresh-status"):
        stale(browser.post(f"{path}/{action}", headers=initial))
    assert browser.get(path).json()["endpoints"][0]["protocol_config"]["ttl"] == 39


def test_cross_origin_console_can_read_revisions_and_send_conditional_writes(browser, monkeypatch):
    register(browser)
    browser.post(CONFIGS, json={"name": "wg0"}).raise_for_status()
    origin = "https://panel.example.org"
    monkeypatch.setattr(main.settings, "cors_allowed_origins", origin)
    with TestClient(main.create_app(), base_url="https://testserver", cookies=browser.cookies) as client:
        headers = {"Origin": origin}
        preflight = client.options(WG, headers={
            **headers, "Access-Control-Request-Method": "PATCH", "Access-Control-Request-Headers": INPUT,
        }).raise_for_status()
        assert INPUT in preflight.headers["access-control-allow-headers"]
        snapshot = client.get(WG, headers=headers).raise_for_status()
        assert HEADER in snapshot.headers["access-control-expose-headers"]
        assert snapshot.headers["access-control-allow-origin"] == origin
        result = client.patch(WG, json={"name": "new"}, headers={
            **headers, **bound(snapshot), "X-Link42-CSRF": "1",
        })
        assert bound(result) != bound(snapshot)


def test_token_revision_ignores_use_but_pins_all_mutations_and_recycled_ids(browser):
    path = "/api/integrations/looking-glass/tokens"
    payload = {"name": "reader", "scopes": ["looking_glass.nodes.read"]}
    first = browser.post(path, json=payload).raise_for_status().json()
    item = f"{path}/{first['id']}"
    version = {INPUT: first["revision"]}
    assert len(first["revision"]) == 64
    with database.SessionLocal.begin() as db:
        key = db.get(models.IntegrationApiKey, first["id"])
        key.last_used_ip = "192.0.2.5"
        key.last_used_at = utc_now()
    assert browser.get(path).json()["items"][0]["revision"] == first["revision"]
    rotated = browser.post(item + "/rotate", headers=version).raise_for_status().json()
    assert rotated["revision"] != first["revision"]
    stale(browser.patch(item, headers=version, json={"enabled": False}))
    stale(browser.post(item + "/rotate", headers=version))
    stale(browser.post(item + "/revoke", headers=version))
    stale(browser.delete(item, headers=version))
    new_version = {INPUT: rotated["revision"]}
    browser.delete(item, headers=new_version).raise_for_status()
    second = browser.post(path, json=payload).raise_for_status().json()
    assert first["id"] == second["id"] and second["revision"] != rotated["revision"]
    stale(browser.delete(item, headers=new_version))
    assert browser.get(path).json()["items"][0]["enabled"]


def test_plugin_action_checks_the_node_that_opened_the_editor(browser):
    register(browser, capabilities=("node_plugin.bird",))
    original = browser.get(NODE).json()["revision"]
    browser.delete(NODE).raise_for_status()
    register(browser, capabilities=("node_plugin.bird",))
    assert browser.get(NODE).json()["revision"] != original
    payload = {"files": [{"resource_key": "/etc/bird/bird.conf", "content": "router id 192.0.2.1;"}]}
    stale(browser.post(NODE + "/plugins/bird/apply_many", json={"payload": payload}, headers={INPUT: original}))
    with database.SessionLocal() as db:
        assert db.scalar(select(func.count()).select_from(models.AgentTask)) == 0
    browser.post(NODE + "/plugins/bird/apply_many", json={"payload": payload}).raise_for_status()


def test_port_revision_protects_reused_entry_ids_and_other_editors(browser):
    register(browser)
    path = NODE + "/port-inventory/entries"
    body = {"protocol": "TCP", "port": 5000}
    original = browser.post(path, json=body).raise_for_status().json()
    item = f"{path}/{original['id']}"
    version = {INPUT: original["revision"]}
    updated = browser.patch(item, json={"purpose": "first"}, headers=version).raise_for_status().json()
    stale(browser.patch(item, json={"purpose": "second"}, headers=version))
    latest = {INPUT: updated["revision"]}
    browser.delete(item, headers=latest).raise_for_status()
    replacement = browser.post(path, json=body).raise_for_status().json()
    assert replacement["id"] == original["id"]
    stale(browser.delete(item, headers=latest))
    assert browser.get(NODE + "/port-inventory").json()["entries"] == [replacement]


def test_inventory_range_binds_empty_and_saved_values_to_the_node(browser):
    register(browser)
    path = NODE + "/port-inventory"
    owner = {INPUT: browser.get(NODE).json()["revision"]}
    empty = bound(browser.get(path, headers=owner))
    first = {"range_start": 4000, "range_end": 4900}
    second = {"range_start": 5000, "range_end": 5500}
    saved = bound(browser.put(path + "/range", json=first, headers=empty))
    assert saved != empty
    stale(browser.put(path + "/range", json=second, headers=empty))
    browser.post(path + "/entries", json={"port": 4444, "protocol": "TCP"}, headers=owner).raise_for_status()
    assert bound(browser.get(path, headers=owner)) == saved
    changed = bound(browser.put(path + "/range", json=second, headers=saved))
    stale(browser.put(path + "/range", json=first, headers=saved))
    assert browser.get(path).json()["setting"] == second
    browser.post(NODE + "/rotate-agent-token", headers=owner).raise_for_status()
    stale(browser.get(path, headers=owner))
    stale(browser.put(path + "/range", json=first, headers=changed))
    # 未携带条件头的原版客户端依然可以写入。
    browser.put(path + "/range", json=first).raise_for_status()
