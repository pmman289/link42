"""在隔离 ASGI 应用内核对新旧 GRE 节点的改名、清理和失败恢复。"""

import json

import pytest
from sqlalchemy import select

from http_fixtures import browser as browser, register
from link42_agent import gre
from link42_agent.config import AgentConfig
from link42_agent.task_handlers import execute_registered_task
from link42_api import database, models
from link42_common.connection_types import GRE_START_WITH_CONFIG, GRE_TASKS as GRE
from test_connection_cleanup import confirm, outstanding
from test_connection_paths import claim, finish, manual, poll
from test_gre_lifecycle_agent import host as host


def legacy_agent(browser):
    agent = register(browser, capabilities=["gre.ipv6.encaplimit"])
    agent["agent_version"] = "0.6.34"
    browser.post("/api/agent/register", json={**agent, "hostname": "legacy"}).raise_for_status()
    return agent


def create(browser, **changes):
    created = browser.post("/api/nodes/1/connections/manual", json=manual(**changes)).raise_for_status().json()
    return "/api/connections/" + created["connection_ref"]


def rename(browser, path):
    request = manual(interface_name="gre1", outer_remote_ip="192.0.2.9")
    browser.patch(path + "/manual", json=request).raise_for_status()


def old_rename(browser, agent, **changes):
    path = create(browser, **changes)
    for kind in (GRE.apply_config, GRE.start):
        finish(browser, agent, claim(browser, agent, kind))
    assert browser.get(path).json()["status"] == "running"
    rename(browser, path)
    return path


@pytest.mark.parametrize("stage", ["pending", "apply", "start"])
@pytest.mark.parametrize("delete", [False, True])
def test_old_agent_stops_both_names_in_order_even_if_an_inflight_deployment_fails(browser, stage, delete):
    agent = legacy_agent(browser)
    path = old_rename(browser, agent)
    inflight = None
    if stage != "pending":
        inflight = claim(browser, agent, GRE.apply_config)
    if stage == "start":
        finish(browser, agent, inflight)
        inflight = claim(browser, agent, GRE.start)
    # 0.6.34 的 stop 只删除 interface_name，本地残留设备不能靠 previous_interface_name 清理。
    live = {"gre0", "gre1"} if stage == "start" else {"gre0"}
    for _ in range(2):
        browser.post(path + "/stop").raise_for_status()
    assert browser.post(path + "/start").status_code == 409
    if inflight:
        assert not poll(browser, agent)
        finish(browser, agent, inflight, status="failed", error="interrupted")
    first = claim(browser, agent, GRE.stop)
    assert first["payload"]["interface_name"] == "gre0"
    assert "previous_interface_name" not in first["payload"]
    if inflight:
        assert first["payload"]["depends_on_task_id"] == inflight["id"]
        assert first["payload"]["continue_after_dependency_failure"] is True
    if delete:
        browser.delete(path).raise_for_status()
        assert browser.get(path).status_code == 404
    else:
        browser.post(path + "/stop").raise_for_status()
    assert not poll(browser, agent)
    live.discard(first["payload"]["interface_name"])
    finish(browser, agent, first)
    if not delete:
        assert browser.get(path).json()["status"] == "changing"
    second = claim(browser, agent, GRE.stop)
    assert second["payload"]["depends_on_task_id"] == first["id"]
    assert not second["payload"].get("continue_after_dependency_failure")
    assert second["payload"]["interface_name"] == "gre1"
    assert first["payload"]["config_identity"] == second["payload"]["config_identity"]
    live.discard(second["payload"]["interface_name"])
    finish(browser, agent, second)
    assert not live
    if delete:
        task = claim(browser, agent, GRE.delete_config)
        assert task["payload"]["depends_on_task_id"] == second["id"]
        assert task["payload"]["config_identity"] == second["payload"]["config_identity"]
        assert task["payload"]["previous_interface_name"] == "gre0"
        assert task["payload"]["interface_name"] == "gre1"
        with database.SessionLocal() as db:
            cleanup = db.scalars(select(models.ConnectionCleanup)).one()
            assert (cleanup.task_id, cleanup.interface_name, cleanup.previous_name) == (task["id"], "gre1", "gre0")
        finish(browser, agent, task)
    else:
        assert browser.get(path).json()["status"] == "stopped"
    assert not poll(browser, agent)


def test_legacy_failure_does_not_mark_stopped_and_can_be_retried(browser):
    agent = legacy_agent(browser)
    path = old_rename(browser, agent)
    browser.post(path + "/stop").raise_for_status()
    first = claim(browser, agent, GRE.stop)
    finish(browser, agent, first, status="failed", error="permission denied")
    assert not poll(browser, agent)
    assert browser.get(path).json()["status"] == "failed"
    browser.post(path + "/stop").raise_for_status()
    for expected in ("gre0", "gre1"):
        task = claim(browser, agent, GRE.stop)
        assert task["payload"]["interface_name"] == expected
        finish(browser, agent, task)
    assert browser.get(path).json()["status"] == "stopped"
    assert not poll(browser, agent)


@pytest.mark.parametrize("failed_name", ["gre0", "gre1"])
def test_retry_of_deleted_legacy_link_preserves_the_remaining_name_dependencies(browser, failed_name):
    agent = legacy_agent(browser)
    path = old_rename(browser, agent)
    browser.delete(path).raise_for_status()
    if failed_name == "gre1":
        finish(browser, agent, claim(browser, agent, GRE.stop))
    failed = claim(browser, agent, GRE.stop)
    assert failed["payload"]["interface_name"] == failed_name
    finish(browser, agent, failed, status="failed", error="permission denied")
    assert not poll(browser, agent)
    record, = outstanding(browser)
    assert record["status"] == "failed" and record["previous_name"] == "gre0"
    for name in ("gre0", "gre1"):
        assert browser.post("/api/nodes/1/connections/manual", json=manual(interface_name=name)).status_code == 409
    confirm(browser, record).raise_for_status()
    previous = None
    for name in (("gre0", "gre1") if failed_name == "gre0" else ("gre1",)):
        step = claim(browser, agent, GRE.stop)
        assert step["payload"]["interface_name"] == name
        assert step["payload"].get("depends_on_task_id") == previous
        finish(browser, agent, step)
        previous = step["id"]
    terminal = claim(browser, agent, GRE.delete_config)
    assert terminal["payload"]["depends_on_task_id"] == previous
    assert terminal["payload"]["previous_interface_name"] == "gre0"
    finish(browser, agent, terminal)
    assert not outstanding(browser) and not poll(browser, agent)


def test_legacy_written_rename_cannot_orphan_a_second_device(browser):
    agent = legacy_agent(browser)
    path = old_rename(browser, agent)
    finish(browser, agent, claim(browser, agent, GRE.apply_config))
    pending = claim(browser, agent, GRE.start)
    finish(browser, agent, pending, status="failed", error="interrupted")
    for name in ("gre0", "gre2"):
        changed = browser.patch(path + "/manual", json=manual(interface_name=name))
        assert changed.status_code == 409 and "complete the pending GRE rename" in changed.json()["detail"]
    assert browser.get(path).json()["name"] == "gre1"
    assert not poll(browser, agent)
    # 可以用相同名称修正配置，再完成第一次改名。
    browser.patch(path + "/manual", json=manual(interface_name="gre1", mtu=1400)).raise_for_status()
    finish(browser, agent, claim(browser, agent, GRE.apply_config))
    start = claim(browser, agent, GRE.start)
    assert start["payload"]["mtu"] == 1400
    finish(browser, agent, start, previous_config_cleanup={"interface_name": "gre0", "deleted": True})
    browser.patch(path + "/manual", json=manual(interface_name="gre2")).raise_for_status()
    assert claim(browser, agent, GRE.apply_config)["payload"]["previous_interface_name"] == "gre1"


def test_cancelled_legacy_apply_is_recreated_before_a_plain_restart(browser):
    agent = legacy_agent(browser)
    path = create(browser)
    for kind in (GRE.apply_config, GRE.start):
        finish(browser, agent, claim(browser, agent, kind))
    browser.patch(path + "/manual", json=manual(mtu=1400)).raise_for_status()
    browser.post(path + "/stop").raise_for_status()
    finish(browser, agent, claim(browser, agent, GRE.stop))
    browser.post(path + "/start").raise_for_status()
    apply = claim(browser, agent, GRE.apply_config)
    assert apply["payload"]["mtu"] == 1400
    finish(browser, agent, apply)
    start = claim(browser, agent, GRE.start)
    assert start["payload"]["depends_on_task_id"] == apply["id"]
    finish(browser, agent, start)
    assert browser.get(path).json()["status"] == "running"


@pytest.mark.parametrize("legacy", [False, True])
def test_stop_during_successful_rename_keeps_old_name_reserved_only_until_cleanup(browser, legacy):
    if legacy:
        agent = legacy_agent(browser)
        path = old_rename(browser, agent)
        finish(browser, agent, claim(browser, agent, GRE.apply_config))
    else:
        agent = register(browser, capabilities=[GRE_START_WITH_CONFIG])
        path = create(browser)
        finish(browser, agent, claim(browser, agent, GRE.start), config_applied=True)
        rename(browser, path)
    start = claim(browser, agent, GRE.start)
    browser.post(path + "/stop").raise_for_status()
    receipt = {} if legacy else {"config_applied": True}
    finish(browser, agent, start, **receipt, previous_config_cleanup={"interface_name": "gre0", "deleted": True})
    assert browser.get(path).json()["status"] == "changing"
    assert browser.post("/api/nodes/1/connections/manual", json=manual()).status_code == 409
    for _ in range(2 if legacy else 1):
        finish(browser, agent, claim(browser, agent, GRE.stop))
    assert browser.get(path).json()["status"] == "stopped"
    assert create(browser) != path


@pytest.mark.parametrize(("previous", "current", "expected"), [
    ("running", "stopped", "running"),
    ("stopped", "running", "running"),
    ("unknown", "stopped", "unknown"),
    ("stopped", "stopped", "stopped"),
])
def test_legacy_status_requires_both_probes_and_retry_deploys_the_new_snapshot(browser, previous, current, expected):
    agent = legacy_agent(browser)
    path = old_rename(browser, agent, outer_local_ip="2001:db8::1", outer_remote_ip="2001:db8::2")
    finish(browser, agent, claim(browser, agent, GRE.apply_config))
    finish(browser, agent, claim(browser, agent, GRE.start), status="failed", error="rename failed")
    for _ in range(2):
        browser.post(path + "/refresh-status").raise_for_status()
    first = claim(browser, agent, GRE.status)
    assert first["payload"]["interface_name"] == "gre0"
    assert first["payload"]["outer_ip_version"] == 6
    finish(browser, agent, first, runtime_status=previous)
    assert browser.get(path).json()["status"] == "failed"
    second = claim(browser, agent, GRE.status)
    assert second["payload"]["interface_name"] == "gre1"
    assert second["payload"]["depends_on_task_id"] == first["id"]
    finish(browser, agent, second, runtime_status=current)
    endpoint, = browser.get(path).json()["endpoints"]
    assert endpoint["runtime_status"] == expected and "rename failed" in endpoint["last_error"]
    assert not poll(browser, agent)
    for _ in range(2):
        browser.post(path + "/start").raise_for_status()
    apply = claim(browser, agent, GRE.apply_config)
    assert apply["payload"]["outer_remote_ip"] == "192.0.2.9"
    finish(browser, agent, apply)
    start = claim(browser, agent, GRE.start)
    assert start["payload"]["depends_on_task_id"] == apply["id"]
    finish(browser, agent, start, previous_config_cleanup={"interface_name": "gre0", "deleted": True})
    assert browser.get(path).json()["status"] == "running"
    browser.post(path + "/refresh-status").raise_for_status()
    task = claim(browser, agent, GRE.status)
    assert "previous_interface_name" not in task["payload"]
    assert "previous_outer_ip_version" not in task["payload"]


def test_downgrade_cannot_dispatch_a_single_name_stop_for_an_interrupted_rename(browser):
    agent = register(browser, capabilities=[GRE_START_WITH_CONFIG])
    path = create(browser)
    finish(browser, agent, claim(browser, agent, GRE.start), config_applied=True)
    rename(browser, path)
    browser.post(path + "/stop").raise_for_status()
    agent.update(agent_version="0.6.34", capabilities=["gre"])
    assert not poll(browser, agent)
    assert browser.get(path).json()["status"] == "failed"
    browser.post(path + "/stop").raise_for_status()
    for name in ("gre0", "gre1"):
        task = claim(browser, agent, GRE.stop)
        assert task["payload"]["interface_name"] == name
        finish(browser, agent, task)
    assert browser.get(path).json()["status"] == "stopped"


def test_cleanup_retry_adapts_to_an_agent_downgraded_after_deletion(browser):
    agent = register(browser, capabilities=[GRE_START_WITH_CONFIG])
    path = create(browser)
    finish(browser, agent, claim(browser, agent, GRE.start), config_applied=True)
    rename(browser, path)
    browser.delete(path).raise_for_status()
    agent.update(agent_version="0.6.34", capabilities=["gre"])
    assert not poll(browser, agent)
    record, = outstanding(browser)
    assert record["status"] == "failed"
    confirm(browser, record).raise_for_status()
    previous = None
    for kind, name in ((GRE.stop, "gre0"), (GRE.stop, "gre1"), (GRE.delete_config, "gre1")):
        step = claim(browser, agent, kind)
        assert step["payload"]["interface_name"] == name
        assert step["payload"].get("depends_on_task_id") == previous
        finish(browser, agent, step)
        previous = step["id"]
    assert not outstanding(browser) and not poll(browser, agent)


def test_split_status_cannot_hide_a_deployment_finished_between_probes(browser):
    agent = legacy_agent(browser)
    path = old_rename(browser, agent)
    finish(browser, agent, claim(browser, agent, GRE.apply_config))
    start = claim(browser, agent, GRE.start)
    browser.post(path + "/refresh-status").raise_for_status()
    first = claim(browser, agent, GRE.status)
    finish(browser, agent, first, runtime_status="running")
    finish(browser, agent, start, status="failed", error="rename failed")
    finish(browser, agent, claim(browser, agent, GRE.status), runtime_status="stopped")
    assert browser.get(path).json()["status"] == "failed"


def test_missing_previous_receipt_does_not_release_the_old_name_or_claim_it_stopped(browser):
    agent = register(browser, capabilities=[GRE_START_WITH_CONFIG])
    path = create(browser)
    finish(browser, agent, claim(browser, agent, GRE.start), config_applied=True)
    rename(browser, path)
    finish(browser, agent, claim(browser, agent, GRE.start), config_applied=True)
    assert browser.post("/api/nodes/1/connections/manual", json=manual()).status_code == 409
    browser.post(path + "/refresh-status").raise_for_status()
    finish(browser, agent, claim(browser, agent, GRE.status), runtime_status="stopped")
    endpoint, = browser.get(path).json()["endpoints"]
    assert endpoint["runtime_status"] == "unknown" and "gre0" in endpoint["last_error"]


@pytest.mark.parametrize("action", ["retry", "stop", "delete"])
def test_combined_rename_restores_old_link_and_accepts_followup_actions(browser, host, action):
    agent = register(browser, capabilities=[GRE_START_WITH_CONFIG])
    config = AgentConfig("https://testserver", 1, agent["token"], gre_dir=str(host.root))

    def run(kind):
        task = claim(browser, agent, kind)
        result = execute_registered_task(kind, task["payload"], config)
        finish(browser, agent, task, **result)
        return result

    path = create(browser)
    run(GRE.start)
    rename(browser, path)
    host.fail_once = ["ip", "addr", "add"]
    rename_task = claim(browser, agent, GRE.start)
    with pytest.raises(RuntimeError, match="configuration failed") as exc:
        execute_registered_task(GRE.start, rename_task["payload"], config)
    finish(browser, agent, rename_task, status="failed", error=str(exc.value))
    assert host.installed == {"gre0": "192.0.2.2"}
    browser.post(path + "/refresh-status").raise_for_status()
    status = run(GRE.status)
    assert status["previous_status"] == {"interface_name": "gre0", "runtime_status": "running"}
    assert status["runtime_status"] == browser.get(path).json()["status"] == "running"
    assert browser.get(path).json()["endpoints"][0]["last_error"]
    if action == "retry":
        browser.post(path + "/start").raise_for_status()
        run(GRE.start)
        assert host.installed == {"gre1": "192.0.2.9"}
        assert not host.config("gre0").exists()
        assert not browser.get(path).json()["endpoints"][0]["last_error"]
        # 原名已经被新连接复用。重启不应重放已完成的改名，旧清理也不能使用新实例的文件。
        create(browser)
        run(GRE.start)
        saved = json.loads(host.config("gre1").read_text())
        assert "previous_interface_name" not in saved
        assert saved["config_identity"] == rename_task["payload"]["config_identity"]
        gre.start_gre_from_config("gre1", config.gre_dir)
        assert host.installed == {"gre0": "192.0.2.2", "gre1": "192.0.2.9"}
        host.calls.clear()
        with pytest.raises(RuntimeError, match="different instance"):
            execute_registered_task(GRE.delete_config, rename_task["payload"], config)
        assert not host.calls
        assert host.config("gre0").exists() and host.config("gre1").exists()
    else:
        if action == "stop":
            browser.post(path + "/stop").raise_for_status()
        else:
            browser.delete(path).raise_for_status()
        stop = run(GRE.stop)
        assert stop["previous_stop"]["runtime_status"] == "stopped" and not host.installed
        if action == "delete":
            run(GRE.delete_config)
            assert not host.config("gre0").exists() and not host.config("gre1").exists()
        else:
            assert host.config("gre0").exists()
            assert browser.get(path).json()["status"] == "stopped"
    assert not poll(browser, agent)
