"""手动部署计划确认与节点改名回执的全流程，包含反复点击、降级、迟到停止。"""

import pytest
from sqlalchemy import select

from http_fixtures import browser as browser, register
from link42_api import database, models
from link42_common.connection_types import WIREGUARD_SAFE_RENAME, WIREGUARD_TASKS


def poll(browser, agent):
    return browser.post("/api/agent/tasks/poll", json=agent).raise_for_status().json()["tasks"]


def report(browser, agent, task, status, **result):
    browser.post(f"/api/agent/tasks/{task['id']}/result", json={
        "node_id": agent["node_id"], "token": agent["token"], "status": status, "result": result,
    }).raise_for_status()


def confirm(browser, path):
    plan = browser.post(f"{path}/plan-apply").raise_for_status().json()
    ref = f"/api/change-plans/{plan['id']}"
    browser.post(f"{ref}/confirm").raise_for_status()
    return ref


def prepare(browser, *, compatible=True, stopped=False):
    agent = register(browser, capabilities=[WIREGUARD_SAFE_RENAME] if compatible else [])
    item = browser.post("/api/nodes/1/wireguard/configs", json={
        "name": "wg0", "tunnel_ips": ["10.0.0.1/32"], "private_key": "test-private",
        "peer": {"public_key": "test-public", "allowed_ips": ["10.0.0.2/32"]},
    }).raise_for_status().json()
    path = f"/api/wireguard/configs/{item['id']}"
    confirm(browser, path)
    task, = poll(browser, agent)
    report(browser, agent, task, "succeeded")
    if stopped:
        browser.post(f"{path}/stop").raise_for_status()
        stop, = poll(browser, agent)
        report(browser, agent, stop, "succeeded")
        assert browser.get(path).json()["runtime_status"] == "stopped"
    browser.patch(path, json={"name": "wg1", "mtu": 1400}).raise_for_status()
    return agent, path, confirm(browser, path)


def test_manual_start_cannot_target_the_old_name_after_confirmation(browser):
    agent, path, _ = prepare(browser, stopped=True)
    assert browser.post(f"{path}/start").status_code == 409
    task, = poll(browser, agent)
    assert task["type"] == WIREGUARD_TASKS.apply_config
    assert browser.post(f"{path}/start").status_code == 409
    report(browser, agent, task, "succeeded", rename_cleanup={"confirmed": True, "previous_interface_name": "wg0"})
    assert browser.get(path).json()["runtime_status"] == "running"
    assert not poll(browser, agent)


@pytest.mark.parametrize("outcome", ["success", "failed", "wrong", "missing"])
def test_operator_stop_while_renaming_targets_the_surviving_interface(browser, outcome):
    agent, path, plan = prepare(browser)
    task, = poll(browser, agent)
    assert task["type"] == WIREGUARD_TASKS.apply_config
    assert task["payload"]["rename_with_rollback"] and task["payload"]["previous_interface_name"] == "wg0"
    browser.post(f"{path}/stop").raise_for_status()
    assert not poll(browser, agent)
    cleanup = {"confirmed": True, "previous_interface_name": "wg2" if outcome == "wrong" else "wg0"}
    if outcome == "failed":
        report(browser, agent, task, "failed", error="failed to start wg1")
    elif outcome == "missing":
        report(browser, agent, task, "succeeded")
    else:
        report(browser, agent, task, "succeeded", rename_cleanup=cleanup)
    expected = "wg1" if outcome == "success" else "wg0"
    assert browser.get(plan).json()["status"] == ("succeeded" if outcome == "success" else "failed")
    stop, = poll(browser, agent)
    assert stop["type"] == WIREGUARD_TASKS.stop and stop["payload"]["interface_name"] == expected
    assert stop["payload"]["depends_on_task_id"] == task["id"]
    report(browser, agent, stop, "succeeded")
    assert browser.get(path).json()["runtime_status"] == "stopped"
    with database.SessionLocal() as db:
        item = db.scalar(select(models.WireGuardInterface))
        assert item.extras.get("previous_interface_name", item.name) == expected
        assert ("MTU = 1400" in item.deployed_config) is (outcome == "success")
        assert db.get(models.AgentTask, stop["id"]).payload["interface_name"] == expected
    assert not poll(browser, agent)


def test_downgrade_after_plan_confirmation_cannot_dispatch_an_unprotected_rename(browser):
    agent, _, plan = prepare(browser)
    agent["capabilities"].remove(WIREGUARD_SAFE_RENAME)
    assert not poll(browser, agent)
    assert browser.get(plan).json()["status"] == "failed"


def test_older_node_receives_existing_three_step_rename(browser):
    agent, _, plan = prepare(browser, compatible=False)
    for task_type, name in (
        (WIREGUARD_TASKS.stop, "wg0"), (WIREGUARD_TASKS.delete_config, "wg0"), (WIREGUARD_TASKS.apply_config, "wg1"),
    ):
        task, = poll(browser, agent)
        assert task["type"] == task_type and task["payload"]["interface_name"] == name
        assert "rename_with_rollback" not in task["payload"]
        assert not poll(browser, agent)
        report(browser, agent, task, "succeeded")
    assert browser.get(plan).json()["status"] == "succeeded"
