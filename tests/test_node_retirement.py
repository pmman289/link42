"""永久离线退役必须有新鲜确认，且只清除本端资源。"""

from datetime import timedelta

import pytest
from fastapi import HTTPException
from sqlalchemy import select

from http_fixtures import browser as browser, register
from link42_api import main, models
from link42_common.time import utc_now


def expire(node_id):
    # 仅让心跳过期，数据库里的 online 标志仍然保留。
    with main.SessionLocal.begin() as db:
        db.get(models.Node, node_id).last_seen_at = utc_now() - timedelta(days=1)


def confirmation(browser, path):
    preview = browser.get(path).raise_for_status().json()
    return {key: preview[key] for key in ("name", "revision")}


def test_retirement_rechecks_identity_heartbeat_and_tasks(browser):
    agent = register(browser)
    path = "/api/nodes/1/retirement"
    assert browser.get(path).status_code == 409
    expire(1)
    old = confirmation(browser, path)
    assert browser.post(path, json={**old, "name": "wrong"}).status_code == 409
    browser.post("/api/agent/register", json=agent).raise_for_status()
    assert browser.post(path, json=old).status_code == 409
    expire(1)
    assert browser.post(path, json=old).status_code == 409
    before = confirmation(browser, path)
    with main.SessionLocal.begin() as db:
        db.add(models.AgentTask(node_id=1, type="wireguard.delete_config", status="running", payload={}))
    assert browser.post(path, json=before).status_code == 409
    assert browser.delete("/api/nodes/1").status_code == 409
    assert browser.get(path).json()["unfinished_tasks"] == 1
    latest = confirmation(browser, path)
    browser.post(path, json=latest).raise_for_status()
    assert browser.post("/api/agent/register", json=agent).status_code == 401
    # 同名新节点可能复用 ID，旧确认不能被重放。
    created = browser.post("/api/nodes", json={"name": "node", "endpoint_ips": ["192.0.2.1"]}).raise_for_status()
    new_id = created.json()["node"]["id"]
    assert browser.post(f"/api/nodes/{new_id}/retirement", json=latest).status_code == 409


def test_retirement_rollback_restores_both_endpoints(browser, monkeypatch):
    register(browser, "west", "192.0.2.1")
    register(browser, "east", "192.0.2.2")
    with main.SessionLocal.begin() as db:
        link = models.Connection(protocol_type="gre", name="gre1 <-> gre2")
        for index, role in enumerate(("local", "peer"), 1):
            link.endpoints.append(models.ConnectionEndpoint(
                node_id=index, role=role, interface_name=f"gre{index}",
            ))
        db.add(link)
    expire(1)
    path = "/api/nodes/1/retirement"
    preview = confirmation(browser, path)

    def conflict(*args, **kwargs):
        raise HTTPException(status_code=409, detail="node has connections")

    monkeypatch.setattr("link42_api.routes.nodes._remove_node_records", conflict)
    assert browser.post(path, json=preview).status_code == 409
    assert confirmation(browser, path) == preview
    with main.SessionLocal() as db:
        link = db.scalars(select(models.Connection)).one()
        assert link.source == "managed-node"
        assert [e.role for e in link.endpoints] == ["local", "peer"]


@pytest.mark.parametrize("retired,other", [(1, 2), (2, 1)])
def test_retirement_preserves_remote_interfaces_and_tasks(browser, monkeypatch, retired, other):
    keys = iter([("private-one", "public-one"), ("private-two", "public-two")])
    monkeypatch.setattr("link42_api.routes.managed_links.generate_wireguard_keypair", lambda: next(keys))
    monkeypatch.setattr("link42_api.routes.managed_links.generate_preshared_key", lambda: "test-shared")
    for index in (1, 2):
        register(browser, f"node-{index}", f"192.0.2.{index}")
    browser.post("/api/nodes/1/wireguard/managed-links", json={
        "peer_node_id": 2, "local_interface_name": "wg1", "peer_interface_name": "wg2",
        "local_tunnel_ips": ["10.0.0.1/32"], "peer_tunnel_ips": ["10.0.0.2/32"],
        "local_listen_port": 51001, "peer_listen_port": 51002,
        "local_endpoint_host": "192.0.2.1", "peer_endpoint_host": "192.0.2.2",
    }).raise_for_status()
    browser.post("/api/nodes/1/connections/managed", json={
        "peer_node_id": 2, "local_interface_name": "gre1", "peer_interface_name": "gre2",
        "local_tunnel_ips": ["10.42.0.1/30"], "peer_tunnel_ips": ["10.42.0.2/30"],
        "local_outer_ip": "192.0.2.1", "peer_outer_ip": "192.0.2.2", "risk_accepted": True,
    }).raise_for_status()
    with main.SessionLocal.begin() as db:
        for interface in db.scalars(select(models.WireGuardInterface)):
            interface.runtime_status = "running"
            monitor = models.LinkMonitor(node_id=interface.node_id, interface_id=interface.id,
                                         name=interface.name, target_host="10.0.0.1")
            db.add(monitor)
            db.flush()
            db.add(models.LinkMonitorSample(monitor_id=monitor.id, checked_at=utc_now(), success=True))
        db.add(models.ChangePlan(title="old", summary="", payload={"task_payload": {"node_id": retired}}))
        remote_tasks = list(db.scalars(select(models.AgentTask.id).where(models.AgentTask.node_id == other)))
    expire(retired)
    node = f"/api/nodes/{retired}"
    assert browser.delete(node).status_code == 409
    path = f"{node}/retirement"
    preview = browser.get(path).raise_for_status()
    assert "private-one" not in preview.text and "test-shared" not in preview.text
    assert preview.json()["peer_nodes"] == [f"node-{other}"]
    assert preview.json()["wireguard_count"] == preview.json()["gre_count"] == 1
    browser.post(path, json=confirmation(browser, path)).raise_for_status()
    assert browser.get(node).status_code == 404
    assert not browser.get("/api/topology").raise_for_status().json()["edges"]
    items = browser.get(f"/api/nodes/{other}/connections").raise_for_status().json()
    assert len(items) == 2
    assert all(item["source"] == "created" and len(item["endpoints"]) == 1 for item in items)
    with main.SessionLocal() as db:
        wg = db.scalars(select(models.WireGuardInterface)).one()
        assert wg.node_id == other and wg.runtime_status == "running" and wg.private_key_value
        assert wg.peers[0].peer_node_id is None and wg.peers[0].peer_interface_id is None
        assert wg.peers[0].preshared_key_value == "test-shared"
        gre = db.scalars(select(models.ConnectionEndpoint)).one()
        assert gre.node_id == other and gre.role == "local"
        assert gre.protocol_config["peer_interface_name"] == f"gre{retired}"
        assert db.scalars(select(models.LinkMonitor)).one().node_id == other
        assert db.scalars(select(models.LinkMonitorSample)).one().success
        assert db.scalars(select(models.ChangePlan)).one().status == "cancelled"
        assert set(db.scalars(select(models.AgentTask.id))) == set(remote_tasks)
    expire(other)
    path = f"/api/nodes/{other}/retirement"
    browser.post(path, json=confirmation(browser, path)).raise_for_status()
    with main.SessionLocal() as db:
        for model in (models.Node, models.Connection, models.ConnectionEndpoint, models.WireGuardPeer,
                      models.WireGuardInterface, models.AgentTask, models.LinkMonitor, models.LinkMonitorSample):
            assert db.scalar(select(model)) is None
