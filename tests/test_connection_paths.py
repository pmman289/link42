"""通过隔离 SQLite 和 ASGI 测试客户端验证 GRE 任务快照、双端事务和旧记录恢复。"""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

from fastapi import HTTPException
import pytest
from sqlalchemy import event, func, select

from control_fixtures import db as db
from http_fixtures import browser as browser, register
from link42_api import database, models, schemas
from link42_api.connection_state import apply_connection_result, gre_previous_config_cleanup_confirmed
from link42_api.gre_service import create_connection_endpoint_task
from link42_api.routes import connections, imports
from link42_common.connection_types import GRE_TASKS, WIREGUARD_TASKS
from link42_common.time import utc_now


def manual(**changes):
    return {
        "interface_name": "gre0", "outer_local_ip": "192.0.2.1", "outer_remote_ip": "192.0.2.2",
        "tunnel_ips": ["10.42.0.1/30"], "routes": ["10.43.0.0/16"], "risk_accepted": True, **changes,
    }


def managed(**changes):
    return {
        "local_interface_name": "gre_east", "peer_interface_name": "gre_west",
        "local_outer_ip": "2001:db8::1", "peer_outer_ip": "2001:db8::2",
        "local_bind_ip": "2001:db8:1::1", "peer_bind_ip": "2001:db8:2::2",
        "local_tunnel_ips": ["fd42::1/127"], "peer_tunnel_ips": ["fd42::/127"],
        "local_routes": ["fd43::/64"], "peer_routes": ["fd44::/64"],
        "gre_key": "4294967295", "encaplimit": 0, "risk_accepted": True, **changes,
    }


def pair(browser):
    return [
        register(browser, f"site-{i}", f"2001:db8::{i}", capabilities=["gre.ipv6", "gre.ipv6.encaplimit"])
        for i in (1, 2)
    ]


def poll(browser, agent):
    return browser.post("/api/agent/tasks/poll", json=agent).raise_for_status().json()["tasks"]


def claim(browser, agent, task_type):
    task, = poll(browser, agent)
    assert task["type"] == task_type and task["payload"]["node_id"] == agent["node_id"]
    return task


def finish(browser, agent, task, status="succeeded", **result):
    browser.post(f"/api/agent/tasks/{task['id']}/result", json={
        "node_id": agent["node_id"], "token": agent["token"], "status": status, "result": result,
    }).raise_for_status()


def test_managed_ipv6_edit_keeps_roles_and_dispatches_one_deployment_per_side(browser):
    agents = pair(browser)
    assert browser.get("/api/nodes/404/connections").status_code == 404
    assert {item["type"] for item in browser.get("/api/protocols").json()} == {"gre", "wireguard"}
    url = "/api/nodes/1/connections/managed"
    assert browser.post(url, json=managed(peer_node_id=1)).status_code == 400
    created = browser.post(url, json=managed(peer_node_id=2)).raise_for_status().json()
    assert created["status"] == "changing"
    ref = "/api/connections/" + created["connection_ref"]
    assert browser.patch(ref + "/manual", json=manual()).status_code == 400
    edit = managed(local_interface_name="gre_e2", peer_interface_name="gre_w2", ttl=44)
    updated = browser.patch(ref, json=edit).raise_for_status().json()
    assert updated["name"] == "gre_e2 <-> gre_w2"
    assert [ep["role"] for ep in updated["endpoints"]] == ["local", "peer"]
    for agent, old, endpoint in zip(agents, ("gre_east", "gre_west"), updated["endpoints"], strict=True):
        number = agent["node_id"]
        listed, = browser.get(f"/api/nodes/{number}/connections").raise_for_status().json()
        assert listed["connection_ref"] == created["connection_ref"]
        apply = claim(browser, agent, GRE_TASKS.apply_config)
        payload = apply["payload"]
        assert payload["interface_name"] == endpoint["interface_name"]
        assert payload["previous_interface_name"] == old
        assert payload["outer_local_ip"] == f"2001:db8:{number}::{number}"
        assert payload["outer_remote_ip"] == f"2001:db8::{3 - number}"
        assert payload["routes"] == endpoint["routes"]
        assert payload["key"] == "4294967295" and payload["encaplimit"] == 0
        assert payload["ttl"] == 44 and payload["mtu"] == 1456
        assert not poll(browser, agent)
        finish(browser, agent, apply)
        start = claim(browser, agent, GRE_TASKS.start)
        assert start["payload"]["depends_on_task_id"] == apply["id"]
        finish(browser, agent, start, previous_config_cleanup={"interface_name": old, "deleted": True})
    assert browser.get(ref).json()["status"] == "running"
    assert browser.post(ref + "/start").json()["status"] == "running"
    for _ in range(2):
        browser.post(ref + "/refresh-status").raise_for_status()
    for agent in agents:
        read = claim(browser, agent, GRE_TASKS.status)
        assert "previous_interface_name" not in read["payload"]
        finish(browser, agent, read, runtime_status="stopped" if agent is agents[0] else "running")
    assert browser.get(ref).json()["status"] == "partial"
    for _ in range(2):
        browser.post(ref + "/start").raise_for_status()
    assert not poll(browser, agents[1])
    start = claim(browser, agents[0], GRE_TASKS.start)
    finish(browser, agents[0], start)
    assert browser.get(ref).json()["status"] == "running"


@pytest.mark.parametrize("remove", [False, True])
def test_repeat_cleanup_after_failed_inflight_rename_still_stops_both_names(browser, remove):
    agent = register(browser)
    created = browser.post("/api/nodes/1/connections/manual", json=manual()).raise_for_status().json()
    ref = "/api/connections/" + created["connection_ref"]
    assert browser.patch(ref, json=managed()).status_code == 400
    original = claim(browser, agent, GRE_TASKS.apply_config)
    renamed = manual(interface_name="gre1", peer_interface_name="remote")
    assert browser.patch(ref + "/manual", json=renamed).json()["name"] == "gre1 -> remote"
    browser.post(ref + "/stop").raise_for_status()
    assert browser.post(ref + "/start").status_code == 409
    assert not poll(browser, agent)
    finish(browser, agent, original, status="failed", error="interrupted")
    if remove:
        browser.delete(ref).raise_for_status()
        assert browser.get(ref).status_code == 404
    else:
        browser.post(ref + "/stop").raise_for_status()
    stop = claim(browser, agent, GRE_TASKS.stop)
    payload = stop["payload"]
    assert payload["interface_name"] == "gre1" and payload["previous_interface_name"] == "gre0"
    assert payload["depends_on_task_id"] == original["id"] and payload["continue_after_dependency_failure"]
    finish(browser, agent, stop)
    if remove:
        cleanup = claim(browser, agent, GRE_TASKS.delete_config)
        assert cleanup["payload"]["depends_on_task_id"] == stop["id"]
        assert cleanup["payload"]["previous_interface_name"] == "gre0"
        finish(browser, agent, cleanup)
    else:
        assert browser.get(ref).json()["status"] == "stopped"
    assert not poll(browser, agent)


def test_rename_and_delete_invalidate_queries_for_the_retired_device(browser):
    agent = register(browser)
    created = browser.post("/api/nodes/1/connections/manual", json=manual()).raise_for_status().json()
    ref = "/api/connections/" + created["connection_ref"]
    for action in ("rename", "delete"):
        browser.post(ref + "/refresh-status").raise_for_status()
        with database.SessionLocal.begin() as session:
            endpoint = session.get(models.ConnectionEndpoint, created["endpoints"][0]["id"])
            create_connection_endpoint_task(session, endpoint, GRE_TASKS.read_config)
        if action == "rename":
            browser.patch(ref + "/manual", json=manual(interface_name="gre1")).raise_for_status()
        else:
            browser.delete(ref).raise_for_status()
        with database.SessionLocal() as session:
            query = select(models.AgentTask.status).where(
                models.AgentTask.type.in_([GRE_TASKS.status, GRE_TASKS.read_config]),
            )
            assert list(session.scalars(query)) == ["cancelled"] * (2 if action == "rename" else 4)
    stop = claim(browser, agent, GRE_TASKS.stop)
    finish(browser, agent, stop)
    claim(browser, agent, GRE_TASKS.delete_config)


@pytest.mark.parametrize("read_first", [False, True])
def test_gre_status_claimed_with_start_never_overrides_it_in_either_report_order(browser, read_first):
    agent = register(browser)
    created = browser.post("/api/nodes/1/connections/manual", json=manual()).raise_for_status().json()
    ref = "/api/connections/" + created["connection_ref"]
    finish(browser, agent, claim(browser, agent, GRE_TASKS.apply_config))
    browser.post(ref + "/refresh-status").raise_for_status()
    start, read = poll(browser, agent)
    assert (start["type"], read["type"]) == (GRE_TASKS.start, GRE_TASKS.status)
    for task in ([read, start] if read_first else [start, read]):
        finish(browser, agent, task, runtime_status="stopped" if task is read else "running")
    assert browser.get(ref).json()["status"] == "running"
    # 独立的新查询应能反映外部停机。
    browser.post(ref + "/refresh-status").raise_for_status()
    finish(browser, agent, claim(browser, agent, GRE_TASKS.status), runtime_status="stopped")
    assert browser.get(ref).json()["status"] == "stopped"


@pytest.mark.parametrize("read_first", [False, True])
def test_wireguard_read_overlapping_apply_preserves_deployed_snapshot(browser, read_first):
    agent = register(browser)
    created = browser.post("/api/nodes/1/wireguard/configs", json={
        "name": "wg0", "tunnel_ips": ["10.42.0.1/32"], "peer": {"public_key": "test"},
    }).raise_for_status().json()
    path = f"/api/wireguard/configs/{created['id']}"
    plan = browser.post(path + "/plan-apply").raise_for_status().json()
    browser.post(f"/api/change-plans/{plan['id']}/confirm").raise_for_status()
    # 未曾部署的草稿不能读取外部同名设备。先确认一次部署，再让更新与读取真正交错。
    assert browser.post(path + "/refresh-deployed").status_code == 409
    initial = claim(browser, agent, WIREGUARD_TASKS.apply_config)
    finish(browser, agent, initial)
    browser.patch(path, json={"name": "wg0", "listen_port": 61234}).raise_for_status()
    plan = browser.post(path + "/plan-apply").raise_for_status().json()
    browser.post(f"/api/change-plans/{plan['id']}/confirm").raise_for_status()
    browser.post(path + "/refresh-deployed").raise_for_status()
    apply, read = poll(browser, agent)
    assert apply["payload"]["config"] != initial["payload"]["config"]
    assert (apply["type"], read["type"]) == (WIREGUARD_TASKS.apply_config, WIREGUARD_TASKS.read_config)
    for task in ([read, apply] if read_first else [apply, read]):
        finish(browser, agent, task, config="before" if task is read else apply["payload"]["config"])
    with database.SessionLocal() as session:
        assert session.get(models.WireGuardInterface, created["id"]).deployed_config == apply["payload"]["config"]
    browser.post(path + "/refresh-deployed").raise_for_status()
    finish(browser, agent, claim(browser, agent, WIREGUARD_TASKS.read_config), config="external edit")
    with database.SessionLocal() as session:
        assert session.get(models.WireGuardInterface, created["id"]).deployed_config == "external edit"


@pytest.mark.parametrize("protocol", ["gre", "wireguard"])
@pytest.mark.parametrize("read", ["status", "read_config"])
def test_late_reads_follow_the_actual_device_name_during_a_rename(db, protocol, read):
    if protocol == "gre":
        tasks, field = GRE_TASKS, "connection_endpoint_id"
        target = models.ConnectionEndpoint(
            connection=models.Connection(protocol_type="gre", name="new"),
            node_id=1, role="local", interface_name="new",
        )
        result = {"runtime_status": "stopped", "config": {"interface_name": "old"}}
    else:
        tasks, field = WIREGUARD_TASKS, "interface_id"
        target = models.WireGuardInterface(node_id=1, name="new")
        result = {"runtime_status": "stopped", "config": "original"}
    target.extras = {"previous_interface_name": "old"}
    db.add(target)
    db.flush()
    for pending in (True, False):
        if not pending:
            target.extras = {}
        target.deployed_config = "latest"
        target.runtime_status = "running"
        task = models.AgentTask(
            node_id=1, type=getattr(tasks, read), status="succeeded", result=result,
            payload={field: target.id, "interface_name": "old"},
        )
        db.add(task)
        db.flush()
        apply_connection_result(db, task)
        # WireGuard 草稿改名前，查询的仍然是节点当前实际名称。
        active = protocol == "wireguard" and pending
        assert target.runtime_status == ("stopped" if active and read == "status" else "running")
        assert target.deployed_config == ("original" if active and read == "read_config" else "latest")


def test_result_order_check_uses_one_indexed_existence_query(db):
    item = models.WireGuardInterface(node_id=1, name="wg0", deployed_config="[Interface]\n")
    db.add(item)
    db.flush()
    task = models.AgentTask(
        node_id=1, type=WIREGUARD_TASKS.status, status="succeeded", started_at=utc_now(),
        payload={"interface_id": item.id}, result={"runtime_status": "running"},
    )
    db.add(task)
    db.flush()
    queries = []

    def capture(conn, cursor, sql, params, *_):
        if "EXISTS" in sql.upper() and "agent_tasks" in sql:
            queries.append((sql, params))

    engine = db.get_bind()
    event.listen(engine, "before_cursor_execute", capture)
    try:
        apply_connection_result(db, task)
    finally:
        event.remove(engine, "before_cursor_execute", capture)
    assert item.runtime_status == "running"
    (sql, params), = queries
    plan = db.connection().exec_driver_sql("EXPLAIN QUERY PLAN " + sql, params).all()
    operations = [row[-1] for row in plan if "agent_tasks" in row[-1]]
    assert operations and all("SEARCH" in operation and "INDEX" in operation for operation in operations)


@pytest.mark.parametrize("cleanup, valid", [
    ({}, False), ({"deleted": True, "interface_name": "other"}, False),
    ({"deleted": True, "dry_run": True}, False), ({"deleted": False, "error": "busy"}, False),
    ({"deleted": True}, True), ({"deleted": False, "interface_name": "old"}, True),
])
def test_gre_previous_name_requires_confirmation_for_same_device(cleanup, valid):
    task = models.AgentTask(type=GRE_TASKS.start, payload={"previous_interface_name": "old"})
    assert gre_previous_config_cleanup_confirmed(task, {"previous_config_cleanup": cleanup}) is valid


def test_peer_task_failure_rolls_back_connection_endpoints_and_first_node_tasks(browser):
    pair(browser)
    with database.engine.begin() as connection:
        connection.exec_driver_sql(
            "CREATE TRIGGER reject_peer BEFORE INSERT ON agent_tasks WHEN NEW.node_id=2 "
            "BEGIN SELECT RAISE(ABORT, 'denied'); END"
        )
    response = browser.post("/api/nodes/1/connections/managed", json=managed(peer_node_id=2))
    assert response.status_code == 409 and "denied" not in response.text
    with database.SessionLocal() as session:
        for model in (models.Connection, models.ConnectionEndpoint, models.AgentTask):
            assert session.scalar(select(func.count(model.id))) == 0


def test_unavailable_peer_never_cancels_or_replaces_local_deployment(browser):
    pair(browser)
    created = browser.post("/api/nodes/1/connections/managed", json=managed(peer_node_id=2)).json()
    path = "/api/connections/" + created["connection_ref"]
    with database.SessionLocal.begin() as session:
        session.get(models.Node, 2).status = "offline"
    for action in ("stop", "start", "refresh-status"):
        assert browser.post(f"{path}/{action}").status_code == 409
    assert browser.patch(path, json=managed(local_interface_name="renamed")).status_code == 409
    assert browser.delete(path).status_code == 409
    assert browser.get(path).json() == created
    with database.SessionLocal() as session:
        assert list(session.scalars(select(models.AgentTask.status))) == ["pending"] * 4


def test_stale_node_losing_agent_capabilities_blocks_gre_creation(browser):
    pair(browser)
    with database.SessionLocal() as stale:
        node = stale.get(models.Node, 2)
        assert "gre.ipv6.encaplimit" in node.agent_capabilities
        with database.SessionLocal.begin() as other:
            other.get(models.Node, node.id).agent_capabilities = ["gre"]
        with pytest.raises(HTTPException) as caught:
            connections.create_managed_connection(1, schemas.GreManagedConnectionCreate(**managed(peer_node_id=2)), stale)
        assert caught.value.status_code == 409 and node.agent_capabilities == ["gre"]
        assert stale.scalar(select(func.count(models.AgentTask.id))) == 0


def test_concurrent_import_and_gre_creation_share_one_node_device_name(browser):
    register(browser)
    with database.SessionLocal.begin() as session:
        session.add(models.ImportCandidate(
            node_id=1, interface_name="gre0", path="/wg/gre0.conf", parsed={"name": "gre0"},
        ))
    ready = Barrier(2, timeout=10)

    def create(protocol):
        with database.SessionLocal() as session:
            ready.wait()
            try:
                if protocol == "gre":
                    connections.create_manual_connection(1, schemas.GreManualConnectionCreate(**manual()), session)
                else:
                    imports.import_candidate(1, schemas.ImportRequest(candidate_id=1), session)
                return 200
            except HTTPException as error:
                return error.status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(create, ["gre", "wireguard"], timeout=15)) == [200, 409]
    with database.SessionLocal() as session:
        imported = session.get(models.ImportCandidate, 1).imported
        assert session.scalar(select(func.count(models.WireGuardInterface.id))) == int(imported)
        assert session.scalar(select(func.count(models.ConnectionEndpoint.id))) == int(not imported)
        assert session.scalar(select(func.count(models.AgentTask.id))) == (0 if imported else 2)


def test_ipv6_mtu_is_an_inner_address_requirement_and_wireguard_refs_are_read_only(browser):
    register(browser, capabilities=["gre.ipv6.encaplimit"])
    url = "/api/nodes/1/connections/manual"
    assert browser.post(url, json=manual(mtu=1279, tunnel_ips=["fd42::1/128"])).status_code == 400
    assert browser.post(url, json=manual(risk_accepted=False)).status_code == 400
    assert browser.post(url, json=manual(outer_remote_ip="2001:db8::2")).status_code == 400
    assert browser.post(url, json=manual(outer_remote_ip="192.0.2.1")).status_code == 400
    body = manual(mtu=1200, outer_local_ip="fe80::1%eth0", outer_remote_ip="fe80::2%eth0")
    created = browser.post(url, json=body).raise_for_status().json()
    assert created["endpoints"][0]["mtu"] == 1200
    update = "/api/connections/" + created["connection_ref"] + "/manual"
    assert browser.patch(update, json={**body, "mtu": 1400}).json()["name"] == "gre0"
    path = "/api/connections/wireguard:1"
    for action in ("start", "stop", "refresh-status"):
        assert browser.post(path + "/" + action).status_code == 400
    assert browser.patch(path + "/manual", json=body).status_code == 400
    assert browser.patch(path, json=managed()).status_code == 400
    assert browser.delete(path).status_code == 400


@pytest.mark.parametrize("config", [
    {}, [], {"outer_local_ip": "192.0.2.1", "outer_remote_ip": "2001:db8::2"},
    {"outer_local_ip": "2001:db8::2", "outer_remote_ip": "2001:db8::0002"},
    {"outer_local_ip": "fe80::1%..", "outer_remote_ip": "fe80::2%eth0"},
    {"outer_local_ip": "192.0.2.1", "outer_remote_ip": "192.0.2.2", "encaplimit": 1},
    {"outer_local_ip": "192.0.2.1", "outer_remote_ip": "192.0.2.2", "ttl": 1, "pmtudisc": False},
    {"outer_local_ip": "192.0.2.1", "outer_remote_ip": "192.0.2.2", "ttl": True},
])
def test_invalid_legacy_outer_snapshot_blocks_start_but_maintains_cleanup(db, config):
    db.get(models.Node, 1).agent_capabilities = ["gre", "gre.ipv6.encaplimit"]
    connection = models.Connection(protocol_type="gre", name="gre0", source="created")
    connection.endpoints = [models.ConnectionEndpoint(
        node_id=1, role="local", interface_name="gre0", tunnel_ips=["10.42.0.1/30"], protocol_config=config,
    )]
    db.add(connection)
    db.commit()
    with pytest.raises(HTTPException) as caught:
        connections.start_connection("gre:1", db)
    assert caught.value.status_code == 409
    assert db.scalar(select(func.count(models.AgentTask.id))) == 0
    connections.delete_connection("gre:1", db)
    assert list(db.scalars(select(models.AgentTask.type).order_by(models.AgentTask.id))) == [
        GRE_TASKS.stop, GRE_TASKS.delete_config,
    ]


def test_malformed_legacy_roles_do_not_cause_duplicate_listing_or_write_to_same_node(db):
    malformed = models.Connection(protocol_type="gre", name="legacy")
    malformed.endpoints = [
        models.ConnectionEndpoint(node_id=1, role="local", interface_name=name) for name in ["a", "b"]
    ]
    empty = models.Connection(protocol_type="gre", name="empty")
    db.add_all([malformed, empty])
    db.commit()
    listed, = connections.list_node_connections(1, db)
    assert listed.id == malformed.id and len(listed.endpoints) == 2
    with pytest.raises(HTTPException) as caught:
        connections.update_connection(listed.connection_ref, schemas.GreManagedConnectionUpdate(**managed()), db)
    assert caught.value.status_code == 409
    with pytest.raises(HTTPException) as caught:
        connections.start_connection(f"gre:{empty.id}", db)
    assert caught.value.status_code == 409
    assert connections.delete_connection(f"gre:{empty.id}", db) == {"status": "deleted"}
    assert db.scalar(select(func.count(models.AgentTask.id))) == 0


def test_combined_gre_deployment_preserves_old_device_and_baseline_across_failed_update(browser, monkeypatch, tmp_path):
    """新协议能力的完整任务往返。仅 ip/内核使用内存替身。"""
    import json

    from link42_agent import gre
    from link42_agent.config import AgentConfig
    from link42_agent.task_handlers import execute_registered_task
    from link42_common.connection_types import GRE_START_WITH_CONFIG
    from gre_fixtures import Host

    agent = register(browser, capabilities=[GRE_START_WITH_CONFIG])
    host = Host(tmp_path)
    monkeypatch.setattr(gre, "SYS_CLASS_NET", host.sys)
    monkeypatch.setattr(gre, "openwrt_gre_available", lambda: False)
    monkeypatch.setattr(gre, "gre_systemd_available", lambda: False)
    monkeypatch.setattr(gre, "ip_command", lambda: "ip")
    monkeypatch.setattr(gre, "run_command", host)
    config = AgentConfig("http://controller", 1, agent["token"], gre_dir=str(tmp_path))
    url = "/api/nodes/1/connections/manual"
    created = browser.post(url, json=manual()).raise_for_status().json()
    ref = "/api/connections/" + created["connection_ref"]

    def deploy(success):
        task = claim(browser, agent, GRE_TASKS.start)
        assert not poll(browser, agent)
        if success:
            result = execute_registered_task(task["type"], task["payload"], config)
            assert result["config_applied"] is True
            finish(browser, agent, task, **result)
        else:
            with pytest.raises(RuntimeError, match="configuration failed") as exc:
                execute_registered_task(task["type"], task["payload"], config)
            finish(browser, agent, task, status="failed", error=str(exc.value))

    def deployed():
        with database.SessionLocal() as db:
            endpoint = db.scalar(select(models.ConnectionEndpoint))
            return json.loads(endpoint.deployed_config)["outer_remote_ip"]

    deploy(True)
    assert deployed() == host.installed["gre0"] == "192.0.2.2"
    host.fail_once = ["ip", "addr", "add"]
    new = manual(interface_name="gre1", outer_remote_ip="192.0.2.3")
    browser.patch(ref + "/manual", json=new).raise_for_status()
    deploy(False)
    assert deployed() == host.installed["gre0"] == "192.0.2.2"
    assert not host.config("gre1").exists() and host.config("gre0").exists()
    browser.post(ref + "/start").raise_for_status()
    deploy(True)
    assert deployed() == host.installed["gre1"] == "192.0.2.3"
    assert not host.config("gre0").exists() and host.config("gre1").exists()
    assert browser.get(ref).json()["status"] == "running"
    assert not poll(browser, agent)
