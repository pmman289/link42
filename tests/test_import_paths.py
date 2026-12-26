"""通过进程内 HTTP、实际队列和隔离 SQLite 验证扫描、接管、撤销与转受管。"""

from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from threading import Barrier

from fastapi import HTTPException
import pytest
from sqlalchemy import func, select

from control_fixtures import db as db
from http_fixtures import browser as browser, register
from link42_api import database, models, schemas
from link42_api.import_candidates import (
    mark_import_candidate_available_for_interface,
    merge_import_scan,
    normalize_import_candidate_parsed,
)
from link42_api.managed_deployment import endpoint_points_to_node, get_replace_interface
from link42_api.routes import imports
from link42_common.connection_types import WIREGUARD_TASKS
from link42_common.time import utc_now
from link42_wireguard import parse_wg_quick, parsed_interface_to_dict


def candidate(name="wg0", endpoint="[2001:db8::2]:51820", port=51234):
    content = (
        f"[Interface]\nPrivateKey = private-{name}\nAddress = fd42::1/128\nListenPort = {port}\n"
        f"[Peer]\nPublicKey = public-{name}\nPresharedKey = shared-{name}\n"
        f"Endpoint = {endpoint}\nAllowedIPs = fd42::2/128\nPersistentKeepalive = off\n"
    )
    return {
        "path": f"/etc/wireguard/{name}.conf", "content": content,
        "parsed": parsed_interface_to_dict(parse_wg_quick(content, name)),
    }


def poll(browser, agent):
    return browser.post("/api/agent/tasks/poll", json=agent).raise_for_status().json()["tasks"]


def finish(browser, agent, task, **result):
    return browser.post(f"/api/agent/tasks/{task['id']}/result", json={
        "node_id": agent["node_id"], "token": agent["token"], "status": "succeeded", "result": result,
    }).raise_for_status()


def scan(browser, agent, *rows):
    url = f"/api/nodes/{agent['node_id']}/wireguard"
    queued = browser.post(url + "/import-scan").raise_for_status().json()
    task, = poll(browser, agent)
    assert task["type"] == "wireguard.import_scan" and task["id"] == queued["task_id"]
    assert browser.post(url + "/import-scan").raise_for_status().json()["task_id"] == task["id"]
    finish(browser, agent, task, candidates=list(rows))
    return browser.get(url + "/import-candidates").raise_for_status().json()


def observe(browser, item):
    return browser.post(f"/api/nodes/{item['node_id']}/wireguard/import", json={"candidate_id": item["id"]})


def test_observation_undo_recovers_latest_scan_and_takeover_leaves_file_untouched(browser):
    agent = register(browser, capabilities=["wg_quick_import"])
    url = "/api/nodes/1/wireguard"
    row = candidate()
    row["parsed"]["warnings"] = ["PrivateKey = private-wg0"]
    row["parsed"]["peers"][0]["warnings"] = ["PresharedKey = shared-wg0"]
    item, = scan(browser, agent, row)
    assert item["warnings"] == ["PrivateKey = <REDACTED>"]
    assert browser.post("/api/nodes/2/wireguard/import", json={"candidate_id": item["id"]}).status_code == 404
    result = observe(browser, item).raise_for_status()
    config = result.json()
    assert config["managed"] is False and config["has_private_key"]
    assert config["primary_peer_endpoint_host"] == "2001:db8::2"
    assert config["primary_peer_endpoint_port"] == 51820
    path = f"/api/wireguard/configs/{config['id']}"
    peer = browser.get(path + "/peer").raise_for_status()
    assert peer.json()["has_preshared_key"] and peer.json()["persistent_keepalive"] == 0
    for secret in ("private-wg0", "shared-wg0"):
        assert secret not in result.text + peer.text + str(item)
    assert observe(browser, item).status_code == 409
    assert scan(browser, agent, candidate(port=52345)) == []
    assert browser.get(path).json()["listen_port"] == 51234
    browser.delete(path, params={"delete_node_config": True}).raise_for_status()
    assert not poll(browser, agent)
    restored, = browser.get(url + "/import-candidates").json()
    again = observe(browser, restored).raise_for_status().json()
    assert again["listen_port"] == 52345
    path = f"/api/wireguard/configs/{again['id']}"
    with database.SessionLocal() as stale:
        old = stale.get(models.WireGuardInterface, again["id"])
        assert not old.managed
        plan = browser.post(path + "/take-over").raise_for_status().json()
        assert plan["status"] == "succeeded" and not plan["diff"]
        with pytest.raises(HTTPException) as caught:
            get_replace_interface(stale, old.id, old.node_id)
        assert caught.value.status_code == 400 and old.managed
    assert browser.post(path.replace("/configs/", "/interfaces/") + "/take-over").status_code == 409
    assert not poll(browser, agent)
    assert browser.get(path).json()["runtime_status"] == "unknown"
    assert browser.delete(path, params={"delete_node_config": True}).status_code == 409
    browser.post(path + "/refresh-status").raise_for_status()
    status, = poll(browser, agent)
    assert status["type"] == WIREGUARD_TASKS.status
    finish(browser, agent, status, runtime_status="running")
    assert browser.delete(path, params={"delete_node_config": True}).status_code == 409
    browser.post(path + "/stop").raise_for_status()
    stop, = poll(browser, agent)
    assert stop["type"] == WIREGUARD_TASKS.stop
    finish(browser, agent, stop)
    browser.delete(path, params={"delete_node_config": True}).raise_for_status()
    assert not browser.get(url + "/import-candidates").json()
    cleanup, = poll(browser, agent)
    assert cleanup["type"] == "wireguard.delete_config"
    assert scan(browser, agent, row) == []
    finish(browser, agent, cleanup)
    assert not browser.get(url + "/import-candidates").json()


@pytest.mark.parametrize("change", ["second-peer", "single", "missing", "mismatched-name"])
def test_rescan_invalidates_old_observation_for_takeover_and_managed_replacement(browser, change):
    agent = register(browser, "east", "2001:db8::1", capabilities=["wg_quick_import"])
    remote = register(browser, "west", "2001:db8::2")
    original, = scan(browser, agent, candidate())
    identifier = observe(browser, original).raise_for_status().json()["id"]
    path = f"/api/wireguard/configs/{identifier}"
    updated = candidate(port=51000)
    if change == "second-peer":
        updated["content"] += "[Peer]\nPublicKey = extra\n"
        updated["parsed"] = parsed_interface_to_dict(parse_wg_quick(updated["content"]))
    if change == "mismatched-name":
        updated["parsed"]["name"] = "wg-another"
    assert scan(browser, agent, *([] if change == "missing" else [updated])) == []
    takeover = browser.post(path + "/take-over")
    assert takeover.status_code == 409
    payload = {
        "peer_node_id": remote["node_id"], "local_interface_name": "wg0", "peer_interface_name": "wg-west",
        "local_tunnel_ips": ["fd42::1/128"], "peer_tunnel_ips": ["fd42::2/128"],
        "local_listen_port": 52222, "peer_listen_port": 51111,
        "local_endpoint_host": "2001:db8::1", "peer_endpoint_host": "2001:db8::2",
        "replace_local_interface_id": identifier,
    }
    denied = browser.post("/api/nodes/1/wireguard/managed-links", json=payload)
    assert denied.status_code == 409
    assert not poll(browser, agent) and not poll(browser, remote)
    assert browser.get(path).json()["managed"] is False
    browser.delete(path).raise_for_status()
    latest = browser.get("/api/nodes/1/wireguard/import-candidates").json()
    if change in {"missing", "mismatched-name"}:
        assert not latest
    else:
        assert observe(browser, latest[0]).json()["listen_port"] == 51000


def test_redeploying_import_does_not_release_the_old_file_as_a_fresh_candidate(browser):
    from link42_common.connection_types import WIREGUARD_SAFE_RENAME

    agent = register(browser, capabilities=["wg_quick_import", WIREGUARD_SAFE_RENAME])
    item, = scan(browser, agent, candidate())
    interface = observe(browser, item).raise_for_status().json()
    path = f"/api/wireguard/configs/{interface['id']}"
    browser.post(path + "/take-over").raise_for_status()
    browser.patch(path, json={"name": "wg1"}).raise_for_status()
    plan = browser.post(path + "/plan-apply").raise_for_status().json()
    browser.post(f"/api/change-plans/{plan['id']}/confirm").raise_for_status()
    apply, = poll(browser, agent)
    finish(browser, agent, apply, rename_cleanup={"previous_interface_name": "wg0", "confirmed": True})
    assert browser.get(path).json()["import_path"] is None
    browser.post(path + "/stop").raise_for_status()
    stop, = poll(browser, agent)
    finish(browser, agent, stop)
    browser.delete(path).raise_for_status()
    assert not browser.get("/api/nodes/1/wireguard/import-candidates").json()
    with database.SessionLocal() as db:
        assert db.get(models.ImportCandidate, item["id"]) is None


def test_late_reports_cannot_restore_cleaned_files_or_overwrite_a_newer_scan(browser):
    agent = register(browser, capabilities=["wg_quick_import"])
    started = utc_now() - timedelta(seconds=10)
    with database.SessionLocal.begin() as session:
        for seconds in (-1, 0):
            session.add(models.AgentTask(
                node_id=1, type=WIREGUARD_TASKS.import_scan, status="running",
                started_at=started + timedelta(seconds=seconds),
            ))
        for seconds, name in [(-5, "again"), (3, "removed")]:
            session.add(models.AgentTask(
                node_id=1, type=WIREGUARD_TASKS.delete_config, status="succeeded",
                payload={"interface_name": name}, finished_at=started + timedelta(seconds=seconds),
            ))
    finish(browser, agent, {"id": 2}, candidates=[candidate("again"), candidate("removed")])
    finish(browser, agent, {"id": 1}, candidates=[candidate("stale")])
    item, = browser.get("/api/nodes/1/wireguard/import-candidates").raise_for_status().json()
    assert item["interface_name"] == "again"
    with database.SessionLocal() as session:
        assert session.get(models.AgentTask, 1).result["partial"] is True
        assert not session.get(models.AgentTask, 2).result.get("partial")


def test_scan_legacy_snapshot_without_raw_requires_explicit_confirmation(browser):
    agent = register(browser)
    row = candidate()
    with database.SessionLocal.begin() as session:
        session.add(models.ImportCandidate(node_id=1, interface_name="wg0", path=row["path"], parsed=row["parsed"]))
    item, = browser.get("/api/nodes/1/wireguard/import-candidates").json()
    config = observe(browser, item).raise_for_status().json()
    path = f"/api/wireguard/interfaces/{config['id']}"
    plan = browser.post(path + "/take-over").raise_for_status().json()
    assert plan["status"] == "draft" and "Endpoint = [2001:db8::2]:51820" in plan["diff"]
    assert "private-wg0" not in plan["diff"] and "shared-wg0" not in plan["diff"]
    assert not poll(browser, agent) and not browser.get(path).json()["managed"]
    confirm = f"/api/change-plans/{plan['id']}/confirm"
    browser.post(confirm).raise_for_status()
    assert browser.post(confirm).status_code == 409
    task, = poll(browser, agent)
    assert task["type"] == "wireguard.apply_config"
    assert "private-wg0" in task["payload"]["config"] and "shared-wg0" in task["payload"]["config"]
    finish(browser, agent, task)
    assert browser.get(path).json()["managed"]


def test_malformed_or_multi_peer_config_never_replaces_an_interface(browser):
    agent = register(browser, capabilities=["wg_quick_import"])
    multi = candidate("multi")
    # 老 Agent 的结构化结果可能只包含首条对端。
    multi["content"] += "[Peer]\nPublicKey = extra\n"
    no_peer = candidate("empty")
    no_peer["parsed"]["peers"] = []
    no_key = candidate("no-key")
    no_key["parsed"]["peers"][0]["public_key"] = None
    items = scan(browser, agent, multi, no_peer, no_key)
    assert len(items) == 3
    for item in items:
        config = observe(browser, item).raise_for_status().json()
        if config["name"] == "multi":
            assert any("多个 Peer" in warning for warning in config["warnings"])
        path = f"/api/wireguard/configs/{config['id']}"
        response = browser.post(path + "/take-over")
        assert response.status_code == (409 if config["name"] == "no-key" else 400)
        assert not browser.get(path).json()["managed"]
    assert not poll(browser, agent)


def test_concurrent_import_and_peer_failure_do_not_leave_a_partial_claim(browser):
    agent = register(browser, capabilities=["wg_quick_import"])
    item, = scan(browser, agent, candidate())
    with database.engine.begin() as conn:
        conn.exec_driver_sql(
            "CREATE TRIGGER reject_import BEFORE INSERT ON wg_peers BEGIN SELECT RAISE(ABORT, 'failed'); END"
        )
    assert observe(browser, item).status_code == 409
    with database.SessionLocal.begin() as session:
        assert not session.get(models.ImportCandidate, item["id"]).imported
        assert session.scalar(select(func.count(models.WireGuardInterface.id))) == 0
        session.connection().exec_driver_sql("DROP TRIGGER reject_import")
    ready = Barrier(2, timeout=10)

    def claim():
        with database.SessionLocal() as session:
            snapshot = session.get(models.ImportCandidate, item["id"])
            assert not snapshot.imported
            ready.wait()
            try:
                imports.import_candidate(1, schemas.ImportRequest(candidate_id=snapshot.id), session)
                return 200
            except HTTPException as error:
                return error.status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = [pool.submit(claim) for _ in range(2)]
        assert sorted(future.result(timeout=15) for future in results) == [200, 409]
    with database.SessionLocal() as session:
        assert session.get(models.ImportCandidate, item["id"]).imported
        assert session.scalar(select(func.count(models.WireGuardInterface.id))) == 1
        assert session.scalar(select(func.count(models.WireGuardPeer.id))) == 1


def test_import_requires_a_successful_claim_and_a_current_node_candidate(db):
    assert not merge_import_scan(db, 1, {"candidates": [candidate()]})
    db.commit()
    db.connection().exec_driver_sql(
        "CREATE TRIGGER refuse_claim BEFORE UPDATE OF imported ON import_candidates BEGIN SELECT RAISE(IGNORE); END"
    )
    for identifier, expected in [(8, 404), (1, 409)]:
        with pytest.raises(HTTPException) as caught:
            imports.import_candidate(1, schemas.ImportRequest(candidate_id=identifier), db)
        assert caught.value.status_code == expected
        db.rollback()
    assert not db.get(models.ImportCandidate, 1).imported
    assert db.scalar(select(func.count(models.WireGuardInterface.id))) == 0


def test_new_name_conflict_evicts_an_unclaimed_candidate_and_cannot_release_another_path(db):
    assert not merge_import_scan(db, 1, {"candidates": [candidate()]})
    db.commit()
    interface = models.WireGuardInterface(node_id=1, name="wg0", source="imported", import_path="missing.conf")
    db.add_all([interface, models.AgentTask(node_id=1, type=WIREGUARD_TASKS.delete_config, payload={})])
    db.commit()
    assert not mark_import_candidate_available_for_interface(db, interface)
    assert not merge_import_scan(db, 1, {"candidates": [candidate()]})
    db.commit()
    assert db.scalar(select(func.count(models.ImportCandidate.id))) == 0


@pytest.mark.parametrize("change, status", [
    ("source", 400), ("missing", 404), ("backend", 409), ("unsupported", 409),
    ("raw", 409), ("name", 409), ("hook", 409), ("mtu", 400),
])
def test_takeover_rechecks_backend_and_rejects_invalid_legacy_snapshots(db, change, status):
    node = db.get(models.Node, 1)
    target = models.WireGuardInterface(
        node_id=1, name="wg0", source="imported", managed=False,
        tunnel_ips=["fd42::1/128"], peers=[models.WireGuardPeer(public_key="test")],
    )
    if change == "source":
        target.source = "created"
    elif change == "backend":
        node.agent_platform = {"service_manager": "openwrt-uci"}
    elif change == "unsupported":
        node.agent_capabilities = []
    elif change == "raw":
        target.deployed_config = "[Interface]\x00"
    elif change == "name":
        target.name = " wg0"
    elif change == "hook":
        target.pre_down = ["before\u2028after"]
    elif change == "mtu":
        target.mtu = 1200
    db.add(target)
    db.commit()
    with pytest.raises(HTTPException) as caught:
        imports.take_over_imported_interface(99 if change == "missing" else target.id, db)
    assert caught.value.status_code == status
    assert not target.managed
    assert db.scalar(select(func.count(models.ChangePlan.id))) == 0
    assert db.scalar(select(func.count(models.AgentTask.id))) == 0


def test_conversion_matches_ipv6_and_dns_without_reusing_old_task_identity(browser, monkeypatch):
    keys = iter([("local-secret", "left"), ("peer-secret", "right")])
    monkeypatch.setattr("link42_api.routes.managed_links.generate_wireguard_keypair", lambda: next(keys))
    monkeypatch.setattr("link42_api.routes.managed_links.generate_preshared_key", lambda: "shared-test")
    left = register(browser, "east", "2001:db8::1", capabilities=["wg_quick_import"])
    right = register(browser, "west", "west.example.org", capabilities=["wg_quick_import"])
    local, = scan(browser, left, candidate("old-east", "WEST.EXAMPLE.ORG.:51111"))
    remote, = scan(browser, right, candidate("old-west", "[2001:db8:0:0:0:0:0:1]:52222"))
    payload = {
        "peer_node_id": right["node_id"], "local_interface_name": "wg-east", "peer_interface_name": "wg-west",
        "local_tunnel_ips": ["fd42::1/128"], "peer_tunnel_ips": ["fd42::2/128"],
        "local_listen_port": 52222, "peer_listen_port": 51111,
        "local_endpoint_host": "2001:db8::1", "peer_endpoint_host": "west.example.org",
        "replace_local_interface_id": observe(browser, local).raise_for_status().json()["id"],
        "replace_peer_interface_id": observe(browser, remote).raise_for_status().json()["id"],
    }
    url = "/api/nodes/1/wireguard/managed-links"
    wrong_node = {**payload, "replace_local_interface_id": payload["replace_peer_interface_id"]}
    assert browser.post(url, json=wrong_node).status_code == 404
    assert not poll(browser, left) and not poll(browser, right)
    created = browser.post(url, json=payload).raise_for_status().json()
    with database.SessionLocal() as session:
        assert session.scalar(select(func.count(models.ImportCandidate.id))) == 0
    for agent, role, old in ((left, "local", "old-east"), (right, "peer", "old-west")):
        identifier = created[f"{role}_interface"]["id"]
        generic = browser.get(f"/api/connections/wireguard:{identifier}").raise_for_status().json()
        assert [e["role"] for e in generic["endpoints"]] == ["local", "peer"]
        stop, = poll(browser, agent)
        assert stop["type"] == "wireguard.stop_interface" and stop["payload"]["interface_name"] == old
        finish(browser, agent, stop)
        cleanup, = poll(browser, agent)
        assert cleanup["type"] == "wireguard.delete_config"
        assert cleanup["payload"]["depends_on_task_id"] == stop["id"]
        finish(browser, agent, cleanup)
        deploy, = poll(browser, agent)
        assert deploy["type"] == "wireguard.apply_config"
        assert deploy["payload"]["depends_on_task_id"] == cleanup["id"]
        assert deploy["payload"]["config_identity"] != stop["payload"]["config_identity"]
        finish(browser, agent, deploy)


def test_match_does_not_confuse_link_local_scopes_or_issue_dns():
    node = models.Node(endpoint_ips=["fe80::1%eth0", "host.example.org", None])
    assert endpoint_points_to_node("[fe80::1%eth0]", node)
    assert not endpoint_points_to_node("fe80::1%ETH0", node)
    assert not endpoint_points_to_node("fe80::1", node)
    assert not endpoint_points_to_node("other.example.org", node)


@pytest.mark.parametrize("endpoint", [
    "host:", "host:abc", "host:+32", "host:１", "host:1_2", "host:65536", ":42", "[]:2",
    "[fe80::1%..]:10", "[2001:db8::1", "[2001:db8::1]:bad", "2001:db8:xx::1", "host:1:2",
    "empty..label:42", "999.1.2.3:42", "[host]:42", "[[::1]]:42",
])
def test_malformed_peer_endpoint_is_never_silently_truncated(endpoint):
    assert normalize_import_candidate_parsed({"name": "wg0", "peers": [{"endpoint": endpoint}]}) is None


@pytest.mark.parametrize("endpoint", ["[fe80::2%eth0]:65535", "[2001:db8::1]", "2001:db8::1", "host.example.org"])
def test_host_only_legacy_and_scoped_ipv6_endpoints_are_preserved(endpoint):
    parsed = normalize_import_candidate_parsed({"name": "wg0", "peers": [{"endpoint": endpoint}]})
    assert parsed["peers"][0]["endpoint"] == endpoint


@pytest.mark.parametrize("data", [
    {"private_key": ["A"]}, {"private_key": {"a": 1}}, {"peers": [{"public_key": {"p": 1}}]},
    {"peers": [{"preshared_key": ["b"]}]}, {"peers": [{"persistent_keepalive": True}]},
    {"peers": [{"warnings": [False]}]}, {"peers": [{"allowed_ips": ["192.0.2.0/24\n"]}]},
    {"post_up": ["a\u2028b"]}, {"table": "\x85"}, {"fwmark": "\u2029"}, {"warnings": ["bad\nline"]},
    {"name": " wg0 "}, {"dns": ["host\u2029"]}, {"listen_port": False}, {"mtu": 575},
])
def test_malformed_snapshot_is_rejected_before_key_storage_or_deployment(data):
    assert normalize_import_candidate_parsed({"name": "wg0", **data}) is None


def test_unreadable_scan_marks_partial_and_mismatched_legacy_name_cannot_be_imported(db):
    assert not merge_import_scan(db, 1, {"candidates": [candidate("keep")]})
    db.commit()
    bad = [
        {**candidate(), "content": content}
        for content in ("[Interface]\x00", "\ud800", "测" * 180000)
    ]
    bad.extend([{**candidate(), "path": "bad\npath"}, {**candidate(), "parsed": None}])
    assert merge_import_scan(db, 1, {"candidates": bad})
    db.commit()
    item, = imports.list_import_candidates(1, db)
    assert item.interface_name == "keep"
    item.interface_name = "different"
    db.commit()
    with pytest.raises(HTTPException) as caught:
        imports.import_candidate(1, schemas.ImportRequest(candidate_id=item.id), db)
    assert caught.value.status_code == 409 and not item.imported


@pytest.mark.parametrize("rename", [True, False])
@pytest.mark.parametrize("outcome", ["succeeded", "failed", "no-confirmation", "downgrade"])
def test_guarded_replacement_uses_one_recoverable_operation_and_retains_retry_context(browser, rename, outcome):
    from hashlib import sha256
    from link42_common.connection_types import WIREGUARD_FILE_GUARD, WIREGUARD_SAFE_RENAME

    capabilities = ["wg_quick_import", WIREGUARD_FILE_GUARD, WIREGUARD_SAFE_RENAME]
    agent = register(browser, "east", "2001:db8::1", capabilities=capabilities)
    other = register(browser, "west", "2001:db8::2", capabilities=capabilities)
    before = candidate()
    item, = scan(browser, agent, before)
    identifier = observe(browser, item).raise_for_status().json()["id"]
    body = {
        "peer_node_id": other["node_id"], "local_interface_name": "wg-east" if rename else "wg0",
        "peer_interface_name": "wg-west", "local_tunnel_ips": ["fd42::1/128"], "peer_tunnel_ips": ["fd42::2/128"],
        "local_listen_port": 52222, "peer_listen_port": 51111, "local_endpoint_host": "2001:db8::1",
        "peer_endpoint_host": "2001:db8::2", "replace_local_interface_id": identifier,
    }
    response = browser.post("/api/nodes/1/wireguard/managed-links", json=body).raise_for_status()
    local_id = response.json()["local_interface"]["id"]
    path = f"/api/wireguard/configs/{local_id}"
    expected = sha256(before["content"].encode()).hexdigest()
    assert "private-wg0" not in response.text and expected not in response.text
    peer, = poll(browser, other)
    assert peer["payload"]["expected_config_sha256"] == "absent"
    finish(browser, other, peer, file_guard_verified=True)
    if outcome == "downgrade":
        assert not poll(browser, {**agent, "capabilities": ["wireguard"]})
        browser.post("/api/agent/heartbeat", json=agent).raise_for_status()
    else:
        task, = poll(browser, agent)
        assert task["type"] == WIREGUARD_TASKS.apply_config
        assert task["payload"]["expected_config_sha256"] == expected
        assert task["payload"].get("rename_with_rollback", False) is rename
        if rename:
            assert task["payload"]["previous_interface_name"] == "wg0"
        if outcome == "failed":
            browser.post(f"/api/agent/tasks/{task['id']}/result", json={
                "node_id": 1, "token": agent["token"], "status": "failed", "result": {"error": "restored"},
            }).raise_for_status()
        else:
            finish(browser, agent, task, file_guard_verified=outcome == "succeeded",
                   rename_cleanup={"previous_interface_name": "wg0", "confirmed": True})
    with database.SessionLocal() as db:
        deployed = db.get(models.WireGuardInterface, local_id)
        assert db.scalar(select(func.count(models.AgentTask.id)).where(
            models.AgentTask.type.in_([WIREGUARD_TASKS.stop, WIREGUARD_TASKS.delete_config])
        )) == 0
        if outcome == "succeeded":
            assert deployed.runtime_status == "running" and deployed.extras["node_config_owned"]
            assert deployed.deployed_config != before["content"]
            assert "previous_interface_name" not in deployed.extras and "replacing_import" not in deployed.extras
            return
        assert deployed.runtime_status == "failed" and deployed.extras["replacing_import"]
        assert deployed.deployed_config == before["content"] and not deployed.extras["node_config_owned"]
    browser.post(path + "/managed-link/start").raise_for_status()
    retry, = poll(browser, agent)
    assert retry["type"] == WIREGUARD_TASKS.apply_config and retry["payload"]["expected_config_sha256"] == expected
    assert not poll(browser, other)
    finish(browser, agent, retry, file_guard_verified=True, rename_cleanup={"previous_interface_name": "wg0", "confirmed": True})
    assert browser.get(path).json()["runtime_status"] == "running"


@pytest.mark.parametrize("marker", [None, False])
def test_legacy_pending_reads_cannot_grant_ownership_to_an_undeployed_draft(browser, marker):
    agent = register(browser)
    with database.SessionLocal.begin() as db:
        db.add(models.WireGuardInterface(
            node_id=1, name="wg0", managed=True, source="created",
            extras={} if marker is None else {"node_config_owned": False},
        ))
        db.add_all(models.AgentTask(
            id=index, node_id=1, type=kind, status="running", started_at=utc_now(),
            payload={"interface_id": 1, "interface_name": "wg0"},
        ) for index, kind in enumerate((WIREGUARD_TASKS.status, WIREGUARD_TASKS.read_config), start=1))
    finish(browser, agent, {"id": 1}, runtime_status="running")
    finish(browser, agent, {"id": 2}, config="unrelated")
    with database.SessionLocal() as db:
        target = db.get(models.WireGuardInterface, 1)
        assert target.runtime_status == "stopped" and not target.deployed_config
    browser.delete("/api/wireguard/configs/1", params={"delete_node_config": True}).raise_for_status()
    assert not poll(browser, agent)
