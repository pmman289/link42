"""删除后的控制面恢复。测试覆盖真实 HTTP、SQLite 队列和两端独立回执，不运行节点命令。"""

from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from threading import Barrier

import pytest
from sqlalchemy import func, select

from http_fixtures import browser as browser, register
from link42_api import database, models
from link42_common.connection_types import GRE_TASKS, WIREGUARD_FILE_GUARD, WIREGUARD_TASKS as WG
from test_connection_paths import claim, finish, manual, poll
from test_import_paths import candidate, scan
from test_managed_link_lifecycle import options


ROOT = "/api/connection-cleanups"
CONFIGS = "/api/nodes/1/wireguard/configs"
GRE = "/api/nodes/1/connections/manual"
CONFIG = "[Interface]\nPrivateKey = node-secret\n"


def outstanding(browser):
    records = browser.get(ROOT).raise_for_status()
    for hidden in ("node-secret", "error-secret", "config_identity", "payload", "result", "sha256"):
        assert hidden not in records.text
    return records.json()


def confirm(browser, record, action="retry", **overrides):
    data = {name: record[name] for name in ("revision", "interface_name")}
    return browser.post(f"{ROOT}/{record['id']}/{action}", json={**data, **overrides})


def delete_wg(browser, agent, name="wg0"):
    with database.SessionLocal.begin() as db:
        db.add(models.WireGuardInterface(
            node_id=agent["node_id"], name=name, managed=True, source="created",
            deployed_config=CONFIG, runtime_status="stopped",
        ))
    result = browser.delete("/api/wireguard/configs/1", params={"delete_node_config": True}).raise_for_status()
    assert result.json() == {"status": "deleted"}
    assert browser.get(CONFIGS).json() == []
    item, = outstanding(browser)
    assert item["status"] == "pending" and item["node_name"] == "node" and item["interface_name"] == name
    assert item["protocol"] == "wireguard"
    return item


def failure(browser, agent):
    entry = delete_wg(browser, agent)
    task = claim(browser, agent, WG.delete_config)
    finish(browser, agent, task, "failed", error="error-secret")
    failed, = outstanding(browser)
    assert failed["status"] == "failed" and failed["task_id"] == entry["task_id"]
    return failed


def test_guarded_file_cleanup_survives_missing_ack_and_holds_device_name_until_real_success(browser):
    agent = register(browser, capabilities=[WIREGUARD_FILE_GUARD, "wg_quick_import"])
    item = delete_wg(browser, agent)
    for action in ("retry", "dismiss"):
        assert confirm(browser, item, action).status_code == 409
    task = claim(browser, agent, WG.delete_config)
    assert confirm(browser, item, "dismiss").status_code == 409
    assert task["payload"]["expected_config_sha256"] == sha256(CONFIG.encode()).hexdigest()
    finish(browser, agent, task)  # 明确要求校验，但成功回执缺失校验标志。
    original, = outstanding(browser)
    assert original["status"] == "failed"
    assert browser.post(CONFIGS, json={"name": "wg0"}).status_code == 409
    assert browser.post(GRE, json=manual(interface_name="wg0")).status_code == 409
    assert browser.delete("/api/nodes/1").status_code == 409
    assert scan(browser, agent, candidate()) == []
    assert confirm(browser, original, interface_name="other").status_code == 412
    assert confirm(browser, original, revision="0" * 32).status_code == 412
    assert confirm(browser, original, command="unexpected").status_code == 422
    assert confirm(browser, original).raise_for_status().json() == {"status": "queued"}
    assert confirm(browser, original).status_code == 412
    after, = outstanding(browser)
    assert after["id"] == original["id"] and after["revision"] != original["revision"]
    retry = claim(browser, agent, WG.delete_config)
    assert retry["id"] != task["id"] and retry["payload"] == task["payload"]
    finish(browser, agent, retry, file_guard_verified=True)
    assert not outstanding(browser) and not poll(browser, agent)
    browser.post(CONFIGS, json={"name": "wg0"}).raise_for_status()


@pytest.mark.parametrize("change", ["offline", "backend", "capability", "other_owner", "task_kind", "task_name", "identity"])
def test_retry_cannot_cross_an_ownership_boundary_or_downgrade_checks(browser, change):
    agent = register(browser, capabilities=[WIREGUARD_FILE_GUARD])
    item = failure(browser, agent)
    with database.SessionLocal.begin() as db:
        task = db.get(models.AgentTask, item["task_id"])
        node = db.get(models.Node, 1)
        if change == "offline":
            node.last_seen_at = None
            node.status = "offline"
        elif change == "backend":
            node.agent_platform = {"service_manager": "openwrt-uci"}
        elif change == "capability":
            node.agent_capabilities = ["wireguard"]
        elif change == "other_owner":
            db.add(models.WireGuardInterface(node_id=1, name="wg0"))
        elif change == "task_kind":
            task.type = WG.apply_config
        elif change == "task_name":
            task.payload = {**task.payload, "interface_name": "other"}
        else:
            task.payload = {**task.payload, "config_identity": "wg:1:different"}
    assert confirm(browser, item).status_code == 409
    assert confirm(browser, item, "dismiss").raise_for_status().json() == {"status": "dismissed"}
    assert not outstanding(browser)
    with database.SessionLocal() as db:
        assert db.scalar(select(func.count(models.AgentTask.id))) == 1
        assert db.get(models.AgentTask, item["task_id"]).status == "failed"


@pytest.mark.parametrize("decisions", [("retry", "retry"), ("dismiss", "retry")])
def test_only_one_confirmation_can_win_even_after_primary_key_reuse(browser, decisions):
    agent = register(browser)
    item = failure(browser, agent)
    gate = Barrier(2)

    def decide(action):
        gate.wait(timeout=5)
        return confirm(browser, item, action).status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(decide, decisions)) == [200, 412]
    if outstanding(browser):
        retry = claim(browser, agent, WG.delete_config)
        finish(browser, agent, retry)
    assert not poll(browser, agent) and not outstanding(browser)
    current = failure(browser, agent)
    assert current["id"] == item["id"]
    assert confirm(browser, item, "dismiss").status_code == 412
    assert confirm(browser, current, "dismiss").status_code == 200
    assert not poll(browser, agent)
    browser.delete("/api/nodes/1").raise_for_status()


@pytest.mark.parametrize("failure_at", ["stop", "delete_config"])
def test_gre_cleanup_only_repeats_failed_steps(browser, failure_at):
    agent = register(browser)
    created = browser.post(GRE, json=manual()).raise_for_status().json()
    browser.delete("/api/connections/" + created["connection_ref"]).raise_for_status()
    stop = claim(browser, agent, GRE_TASKS.stop)
    if failure_at == "stop":
        finish(browser, agent, stop, "failed")
        assert not poll(browser, agent)
    else:
        finish(browser, agent, stop)
        finish(browser, agent, claim(browser, agent, GRE_TASKS.delete_config), "failed")
    item, = outstanding(browser)
    assert item["status"] == "failed" and item["protocol"] == "gre"
    confirm(browser, item).raise_for_status()
    if failure_at == "stop":
        repeated = claim(browser, agent, GRE_TASKS.stop)
        assert "depends_on_task_id" not in repeated["payload"]
        finish(browser, agent, repeated)
    final = claim(browser, agent, GRE_TASKS.delete_config)
    assert final["payload"]["interface_name"] == "gre0"
    assert "routes" not in final["payload"] and "config" not in final["payload"]
    if failure_at == "stop":
        assert final["payload"]["depends_on_task_id"] == repeated["id"]
    else:
        assert "depends_on_task_id" not in final["payload"]
    finish(browser, agent, final)
    assert not outstanding(browser)


def test_middleware_failure_on_one_side_keeps_its_cleanup_without_replaying_the_other_side(browser):
    left = register(browser, "left")
    right = register(browser, "right", "192.0.2.2")
    body = options("udp2raw", password="node-secret")
    body["udp2raw"] = body["udp2raw"].model_dump()
    browser.post("/api/nodes/1/wireguard/managed-links", json={**body, "peer_node_id": 2}).raise_for_status()
    path = "/api/wireguard/configs/1/managed-link"
    for agent in (left, right):
        for kind in ("middleware.install", "middleware.udp2raw.apply", WG.apply_config):
            finish(browser, agent, claim(browser, agent, kind))
    browser.post(path + "/stop").raise_for_status()
    for agent in (left, right):
        for kind in (WG.stop, "middleware.udp2raw.stop"):
            finish(browser, agent, claim(browser, agent, kind))
    browser.delete(path, params={"delete_node_config": True}).raise_for_status()
    assert len(outstanding(browser)) == 2
    for agent in (left, right):
        finish(browser, agent, claim(browser, agent, "middleware.udp2raw.stop"))
        removal = claim(browser, agent, "middleware.udp2raw.delete")
        if agent is left:
            finish(browser, agent, removal)
            finish(browser, agent, claim(browser, agent, WG.delete_config))
        else:
            finish(browser, agent, removal, "failed")
            assert not poll(browser, agent)
    item, = outstanding(browser)
    assert item["node_id"] == 2 and item["status"] == "failed"
    confirm(browser, item).raise_for_status()
    assert not poll(browser, left)
    resumed = claim(browser, right, "middleware.udp2raw.delete")
    assert resumed["payload"]["instance"] == removal["payload"]["instance"]
    assert "password" not in resumed["payload"] and "depends_on_task_id" not in resumed["payload"]
    finish(browser, right, resumed)
    cleanup = claim(browser, right, WG.delete_config)
    assert cleanup["payload"]["depends_on_task_id"] == resumed["id"]
    finish(browser, right, cleanup)
    assert not outstanding(browser)


def test_cleanup_decisions_require_an_authenticated_administrator_and_csrf(browser):
    item = failure(browser, register(browser))
    browser.headers.pop("X-Link42-CSRF")
    assert confirm(browser, item).status_code == 403
    browser.headers["X-Link42-CSRF"] = "1"
    browser.post("/api/auth/logout").raise_for_status()
    assert browser.get(ROOT).status_code == 401
    assert confirm(browser, item).status_code == 401
    assert confirm(browser, item, "dismiss").status_code == 401
