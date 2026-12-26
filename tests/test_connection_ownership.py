"""使用同一真实任务编排、SQLite 和合成节点回执，验证配置归属与失败恢复。"""

import json
from hashlib import sha256

from fastapi import HTTPException
import pytest
from sqlalchemy import select, text

from http_fixtures import browser as browser, register
from link42_api import database, models, schemas, secret_store
from link42_api.routes import agent as agent_api, interfaces, managed_links
from link42_api.wireguard_tasks import create_interface_task
from link42_common.connection_types import (
    GRE_TASKS, WIREGUARD_FILE_GUARD, WIREGUARD_SAFE_RENAME, WIREGUARD_TASKS as WG, WIREGUARD_UCI_GUARD,
)
from link42_common.security import hash_token
from test_connection_cleanup import confirm, delete_wg, outstanding
from test_connection_paths import claim, finish, manual, poll
from test_import_paths import candidate, observe, scan
from test_managed_link_lifecycle import create, db as db, options, queue
from test_wg_lifecycle_guards import retire
from test_wireguard_rename_http import confirm as plan_apply


def setup_nodes(db, backend="file"):
    for number in (1, 2):
        node = db.get(models.Node, number)
        node.agent_token_hash = hash_token(f"fixture-{number}")
        if backend == "file":
            node.agent_capabilities = [*node.agent_capabilities, WIREGUARD_FILE_GUARD, WIREGUARD_SAFE_RENAME]
        elif backend == "uci":
            node.agent_platform = {"service_manager": "openwrt-uci"}
            node.agent_capabilities = ["wireguard", "service:openwrt-uci", WIREGUARD_UCI_GUARD, WIREGUARD_SAFE_RENAME]
        elif backend == "baseline":
            node.agent_version = "0.6.28"
    db.commit()


def tasks(db, number=1, **metadata):
    payload = schemas.AgentPollRequest(node_id=number, token=f"fixture-{number}", **metadata)
    return agent_api.agent_poll(payload, db).tasks


def take(db, kind, number=1):
    item, = tasks(db, number)
    assert item.type == kind
    return item


def report(db, task, ok=True, **result):
    number = task.payload["node_id"]
    payload = schemas.AgentTaskResultRequest(
        node_id=number, token=f"fixture-{number}", status="succeeded" if ok else "failed", result=result,
    )
    agent_api.agent_task_result(task.id, payload, db)


def deploy(db, plugin=None, backend="file"):
    setup_nodes(db, backend)
    left, right = create(db, plugin)
    for number in (1, 2):
        if plugin == "udp2raw":
            report(db, take(db, "middleware.install", number))
        if plugin:
            report(db, take(db, f"middleware.{plugin}.apply", number))
        initial = take(db, WG.apply_config, number)
        if backend == "file":
            assert initial.payload["expected_config_sha256"] == "absent"
        elif backend == "uci":
            assert initial.payload["uci_ownership"] == "absent"
        report(db, initial, file_guard_verified=True, uci_guard_verified=True)
    return left, right


@pytest.mark.parametrize("backend", ["file", "uci", "baseline"])
@pytest.mark.parametrize("legacy_waiter", [False, True])
def test_failed_initial_deployment_cannot_stop_an_external_device(db, backend, legacy_waiter):
    setup_nodes(db, backend)
    left, _ = create(db)
    deployed = take(db, WG.apply_config)
    managed_links.stop_managed_link(left, db)
    waiting = queue(db)[WG.stop]
    assert waiting.payload["depends_on_task_id"] == deployed.id
    assert not waiting.payload.get("continue_after_dependency_failure")
    if legacy_waiter:
        waiting.payload = {**waiting.payload, "continue_after_dependency_failure": True}
        db.commit()
    report(db, deployed, False, error="target already exists")
    assert not tasks(db)
    assert waiting.status == "failed"
    managed_links.stop_managed_link(left, db)
    assert not tasks(db)
    assert db.get(models.WireGuardInterface, left).runtime_status == "stopped"


@pytest.mark.parametrize("backend", ["file", "uci"])
@pytest.mark.parametrize("ok", [True, False])
@pytest.mark.parametrize("rename", [True, False])
def test_stop_during_edit_follows_the_deployed_version_after_success_or_rollback(db, backend, ok, rename):
    left, _ = deploy(db, backend=backend)
    old = db.get(models.WireGuardInterface, left).deployed_config
    settings = {**options(), "mtu": 1380}
    if rename:
        settings["local_interface_name"] = "new1"
    managed_links.update_managed_link(left, schemas.ManagedLinkUpdate(**settings), db)
    changed = take(db, WG.apply_config)
    if rename:
        with pytest.raises(HTTPException) as busy:
            managed_links.update_managed_link(left, schemas.ManagedLinkUpdate(**{**settings, "mtu": 1370}), db)
        assert busy.value.status_code == 409
        db.rollback()
    managed_links.stop_managed_link(left, db)
    assert not tasks(db)
    report(db, changed, ok, file_guard_verified=True, uci_guard_verified=True,
           rename_cleanup={"confirmed": True, "previous_interface_name": "wg1"})
    stop = take(db, WG.stop)
    assert stop.payload["interface_name"] == ("new1" if ok and rename else "wg1")
    expected = changed.payload["config"] if ok else old
    if backend == "file":
        assert stop.payload["expected_config_sha256"] == sha256(expected.encode()).hexdigest()
    else:
        assert stop.payload["uci_ownership"] == "managed"
    report(db, stop)
    assert queue(db)[WG.stop].status == "failed"
    managed_links.stop_managed_link(left, db)
    report(db, take(db, WG.stop), file_guard_verified=True, uci_guard_verified=True)
    assert db.get(models.WireGuardInterface, left).runtime_status == "stopped"


@pytest.mark.parametrize("backend", ["file", "uci"])
def test_restart_preserves_ownership_checks_and_rejects_downgrade(db, backend):
    left, _ = deploy(db, backend=backend)
    managed_links.stop_managed_link(left, db)
    for i in (1, 2):
        report(db, take(db, WG.stop, i), file_guard_verified=True, uci_guard_verified=True)
    managed_links.start_managed_link(left, db)
    first = take(db, WG.start)
    if backend == "file":
        assert first.payload["expected_config_sha256"] != "absent"
    else:
        assert first.payload["uci_ownership"] == "managed"
    report(db, first)
    assert queue(db)[WG.start].status == "failed"
    assert not tasks(db, 2, capabilities=["wireguard"])
    assert queue(db, 2)[WG.start].status == "failed"
    with pytest.raises(HTTPException) as blocked:
        managed_links.start_managed_link(left, db)
    assert blocked.value.status_code == 409
    db.rollback()
    assert not tasks(db)


@pytest.mark.parametrize("initial_backend", ["uci", "file"])
@pytest.mark.parametrize("change", ["backend", "capabilities"])
def test_a_changed_node_never_receives_or_automatically_replays_the_old_delete(browser, initial_backend, change):
    node = register(browser, capabilities=[WIREGUARD_FILE_GUARD])
    uci = {**node, "platform": {"service_manager": "openwrt-uci"},
           "capabilities": ["wireguard", "service:openwrt-uci", WIREGUARD_UCI_GUARD]}
    original, switched = (uci, node) if initial_backend == "uci" else (node, uci)
    after = switched if change == "backend" else {**original, "capabilities": []}
    assert not poll(browser, original)
    pending = delete_wg(browser, original)
    for _ in range(2):
        assert not poll(browser, after)
        failed, = outstanding(browser)
        assert failed["status"] == "failed"
        assert confirm(browser, failed).status_code == 409
        assert not poll(browser, original)
        confirm(browser, failed).raise_for_status()
    retry = claim(browser, original, WG.delete_config)
    assert retry["id"] != pending["task_id"]
    assert retry["payload"]["requires_uci_backend"] is (initial_backend == "uci")
    if initial_backend == "uci":
        assert retry["payload"]["uci_ownership"] == "imported"
    finish(browser, original, retry, file_guard_verified=True, uci_guard_verified=True)
    assert not outstanding(browser)


def test_absent_file_cannot_regrant_ownership_on_delete(db):
    setup_nodes(db)
    item = models.WireGuardInterface(
        node_id=1, name="wg0", source="created", deployed_config="fixture", runtime_status="stopped",
        managed=True, extras={"node_config_owned": True},
    )
    db.add(item)
    db.commit()
    interfaces.refresh_deployed_config(item.id, db)
    report(db, take(db, WG.read_config), exists=False, config="")
    assert item.deployed_config is None and item.extras["node_config_owned"] is False
    interfaces.delete_interface(item.id, db, delete_node_config=True)
    assert not tasks(db)


@pytest.mark.parametrize("part", ["stop", "previous_stop", "previous_config"])
def test_legacy_gre_delete_dry_run_never_frees_the_name(browser, part):
    node = {**register(browser), "agent_version": "0.6.28"}
    assert not poll(browser, node)
    added = browser.post("/api/nodes/1/connections/manual", json=manual()).raise_for_status().json()
    browser.delete("/api/connections/" + added["connection_ref"]).raise_for_status()
    finish(browser, node, claim(browser, node, GRE_TASKS.stop), runtime_status="stopped")
    deletion = claim(browser, node, GRE_TASKS.delete_config)
    finish(browser, node, deletion, deleted=False, runtime_status="stopped", **{part: {"dry_run": True}})
    item, = outstanding(browser)
    assert item["status"] == "failed"
    assert browser.post("/api/nodes/1/connections/manual", json=manual()).status_code == 409
    confirm(browser, item).raise_for_status()
    finish(browser, node, claim(browser, node, GRE_TASKS.delete_config), deleted=True)
    assert not outstanding(browser)


@pytest.mark.parametrize("plugin", ["udp2raw", "mimic"])
def test_reverse_only_retirement_recovers_the_managed_peer(db, plugin):
    left, _ = deploy(db, plugin)
    survivor = db.get(models.WireGuardInterface, left)
    survivor.peers[0].peer_node_id = survivor.peers[0].peer_interface_id = None
    db.commit()
    item = retire(db, 2)
    assert item.source == item.peers[0].source == "created"
    binding = item.extras["retained_middleware"]
    assert binding["plugin"] == plugin and "password" not in binding
    interfaces.stop_interface(item.id, db)
    report(db, take(db, WG.stop), file_guard_verified=True)
    assert take(db, f"middleware.{plugin}.stop").payload["instance"] == binding["instance"]

@pytest.mark.parametrize("remove_node", [False, True])
def test_legacy_document_tasks_and_plans_are_cancelled_only_for_the_removed_target(db, remove_node):
    setup_nodes(db, "baseline")
    tasks_and_plans = []
    for index in (1, 2):
        node_id = index if remove_node else 1
        item = models.WireGuardInterface(
            node_id=node_id, name=f"wg{index}", runtime_status="stopped", managed=True, source="created",
            deployed_config="already applied",
        )
        db.add(item)
        db.flush()
        task = create_interface_task(item, WG.apply_config, {"config": "planned"})
        plan = models.ChangePlan(title="legacy", summary="fixture", payload={"task_payload": task.payload})
        db.add_all([task, plan])
        db.flush()
        for entry in (task, plan):
            db.execute(text(f"UPDATE {entry.__tablename__} SET payload=:old WHERE id=:id"), {
                "old": json.dumps(secret_store.encrypt_json_document(entry.payload)), "id": entry.id,
            })
        tasks_and_plans.append((task.id, plan.id))
    db.commit()
    first, other = tasks_and_plans
    if remove_node:
        retire(db, 1)
        assert db.get(models.AgentTask, first[0]) is None
    else:
        interfaces.delete_interface(1, db)
        assert db.get(models.AgentTask, first[0]).status == "cancelled"
    assert db.get(models.ChangePlan, first[1]).status == "cancelled"
    assert db.get(models.ChangePlan, other[1]).status == "draft"
    assert take(db, WG.apply_config, 2 if remove_node else 1).id == other[0]
    assert not tasks(db, 2 if remove_node else 1)


@pytest.mark.parametrize("same_target", [True, False])
def test_legacy_write_only_supersedes_reads_of_its_own_instance(db, same_target):
    left, right = deploy(db)
    item = db.get(models.WireGuardInterface, left)
    before = item.deployed_config
    interfaces.refresh_deployed_config(left, db)
    read = take(db, WG.read_config)
    changed = create_interface_task(item, WG.apply_config, {"config": "updated"})
    if not same_target:
        changed.payload["interface_id"] = right
    changed.status = "running"
    db.add(changed)
    db.flush()
    db.execute(text("UPDATE agent_tasks SET payload=:old WHERE id=:id"), {
        "old": json.dumps(secret_store.encrypt_json_document(changed.payload)), "id": changed.id,
    })
    db.commit()
    report(db, read, exists=True, config="new observation")
    assert item.deployed_config == (before if same_target else "new observation")


@pytest.mark.parametrize("plugin", ["udp2raw", "mimic"])
@pytest.mark.parametrize("action", ["start", "edit", "stop", "delete", "switch"])
def test_failed_middleware_switch_cannot_skip_or_retarget_the_previous_instance(db, plugin, action):
    left, right = deploy(db, plugin)
    original = queue(db)[f"middleware.{plugin}.apply"]
    prefix = f"middleware.{plugin}."
    old_role = "mode" if plugin == "udp2raw" else "bind_interface"
    managed_links.update_managed_link(left, schemas.ManagedLinkUpdate(**options()), db)
    report(db, take(db, prefix + "stop"), False, error="service busy")
    report(db, take(db, prefix + "delete"), False, error="service busy")
    assert not tasks(db) and queue(db)[WG.apply_config].status == "failed"
    for kind in (prefix + "stop", prefix + "delete", WG.apply_config):
        report(db, take(db, kind, 2), file_guard_verified=True)
    assert not db.get(models.WireGuardInterface, right).extras.get("middleware_cleanup_id")
    if action == "start":
        managed_links.start_managed_link(right, db)
        assert not tasks(db, 2)
    elif action == "edit":
        managed_links.update_managed_link(left, schemas.ManagedLinkUpdate(**{**options(), "mtu": 1360}), db)
    elif action == "switch":
        other = "udp2raw" if plugin == "mimic" else "mimic"
        managed_links.update_managed_link(left, schemas.ManagedLinkUpdate(**options(other, password="changed")), db)
    else:
        if action == "stop":
            managed_links.stop_managed_link(right, db)
            report(db, take(db, WG.stop), file_guard_verified=True)
            report(db, take(db, WG.stop, 2), file_guard_verified=True)
        else:
            # 模拟两端观测均已停止，旧版清理任务仍处于失败状态。
            for item in db.scalars(select(models.WireGuardInterface)):
                item.runtime_status = "stopped"
            db.commit()
            managed_links.delete_managed_link(left, db, delete_node_config=True)
    for kind in (prefix + "stop", prefix + "delete"):
        job = take(db, kind)
        assert "password" not in job.payload and "config" not in job.payload
        assert job.payload["instance"] == original.payload["instance"]
        assert job.payload[old_role] == original.payload[old_role]
        report(db, job)
    if action == "delete":
        report(db, take(db, WG.delete_config), file_guard_verified=True)
        assert db.scalar(select(models.ConnectionCleanup).where(models.ConnectionCleanup.node_id == 1)) is None
        return
    assert not db.get(models.WireGuardInterface, left).extras.get("middleware_cleanup_id")
    if action == "stop":
        assert not tasks(db)
        return
    if action == "switch":
        if other == "udp2raw":
            report(db, take(db, "middleware.install"))
        report(db, take(db, f"middleware.{other}.apply"))
    report(db, take(db, WG.apply_config), file_guard_verified=True)
    assert not tasks(db)


@pytest.mark.parametrize("outcome", ["failed", "no_cleanup", "dry", "wrong", "lost_version"])
def test_baseline_agent_keeps_imported_source_until_replacement_and_cleanup_are_confirmed(browser, outcome):
    node = {**register(browser, "east", "2001:db8::1", capabilities=["wg_quick_import"]), "agent_version": "0.6.28"}
    other = register(browser, "west", "2001:db8::2", capabilities=[WIREGUARD_FILE_GUARD, WIREGUARD_SAFE_RENAME])
    before = candidate()
    entry, = scan(browser, node, before)
    identifier = observe(browser, entry).raise_for_status().json()["id"]
    body = {
        "peer_node_id": 2, "local_interface_name": "wg-east", "peer_interface_name": "wg-west",
        "local_tunnel_ips": ["fd42::1/128"], "peer_tunnel_ips": ["fd42::2/128"],
        "local_listen_port": 52222, "peer_listen_port": 51111, "local_endpoint_host": "2001:db8::1",
        "peer_endpoint_host": "2001:db8::2", "replace_local_interface_id": identifier,
    }
    response = browser.post("/api/nodes/1/wireguard/managed-links", json=body).raise_for_status()
    item_id = response.json()["local_interface"]["id"]
    path = f"/api/wireguard/configs/{item_id}/managed-link"
    finish(browser, other, claim(browser, other, WG.apply_config), file_guard_verified=True)
    stop = claim(browser, node, WG.stop)
    assert stop["payload"]["interface_name"] == "wg0"
    finish(browser, node, stop)
    real = {"previous_interface_name": "wg0", "delete_config": {"changed": True}}
    if outcome == "lost_version":
        assert not poll(browser, {**node, "agent_version": "0.6.20"})
        assert not poll(browser, node)
    else:
        apply = claim(browser, node, WG.apply_config)
        assert apply["payload"]["depends_on_task_id"] == stop["id"]
        assert apply["payload"]["legacy_rename_after_apply"] is True
        cleanup = {
            "no_cleanup": {}, "failed": {}, "dry": {**real, "delete_config": {"changed": False, "dry_run": True}},
            "wrong": {**real, "previous_interface_name": "other"},
        }[outcome]
        finish(browser, node, apply, status="failed" if outcome == "failed" else "succeeded", rename_cleanup=cleanup)
    with database.SessionLocal() as db:
        target = db.get(models.WireGuardInterface, item_id)
        assert target.runtime_status == "failed" and target.deployed_config == before["content"]
        assert target.extras["previous_interface_name"] == "wg0" and target.extras["legacy_replacement"]
    browser.post(path + "/start").raise_for_status()
    finish(browser, node, claim(browser, node, WG.stop))
    retry = claim(browser, node, WG.apply_config)
    assert retry["payload"]["previous_interface_name"] == "wg0"
    finish(browser, node, retry, rename_cleanup=real)
    assert not poll(browser, other) and not poll(browser, node)
    with database.SessionLocal() as db:
        target = db.get(models.WireGuardInterface, item_id)
        assert target.runtime_status == "running" and target.extras["node_config_owned"]
        assert target.deployed_config == retry["payload"]["config"]
        assert not {"replacing_import", "legacy_replacement", "previous_interface_name"}.intersection(target.extras)
        assert db.scalar(select(models.AgentTask).where(models.AgentTask.type == WG.delete_config)) is None


def test_manual_plan_on_baseline_agent_never_deletes_the_old_configuration_before_start(browser):
    node = {**register(browser), "agent_version": "0.6.28"}
    assert not poll(browser, node)
    response = browser.post("/api/nodes/1/wireguard/configs", json={
        "name": "wg0", "tunnel_ips": ["10.0.0.1/32"], "private_key": "test",
        "peer": {"public_key": "other", "allowed_ips": ["10.0.0.2/32"]},
    }).raise_for_status()
    path = f"/api/wireguard/configs/{response.json()['id']}"
    plan_apply(browser, path)
    finish(browser, node, claim(browser, node, WG.apply_config))
    browser.patch(path, json={"name": "new0"}).raise_for_status()
    plan = plan_apply(browser, path)
    stop = claim(browser, node, WG.stop)
    assert stop["payload"]["interface_name"] == "wg0"
    finish(browser, node, stop)
    apply = claim(browser, node, WG.apply_config)
    assert apply["payload"]["previous_interface_name"] == "wg0"
    finish(browser, node, apply, rename_cleanup={"previous_interface_name": "wg0", "delete_config": {"changed": False}})
    assert browser.get(plan).json()["status"] == "succeeded"
    assert not poll(browser, node)
def test_upgrade_with_a_waiting_unconditional_delete_requires_a_new_decision(browser):
    node = {**register(browser), "agent_version": "0.6.28"}
    assert not poll(browser, node)
    delete_wg(browser, node)
    upgraded = {**node, "agent_version": "0.7.0", "capabilities": ["wireguard", WIREGUARD_FILE_GUARD]}
    assert not poll(browser, upgraded)
    failed, = outstanding(browser)
    assert failed["status"] == "failed" and confirm(browser, failed).status_code == 409
    confirm(browser, failed, "dismiss").raise_for_status()
    assert not outstanding(browser) and not poll(browser, upgraded)
