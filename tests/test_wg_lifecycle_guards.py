"""WireGuard 部署取消、节点文件归属以及退役保留端的实例生命周期。"""

from datetime import timedelta

import pytest
from sqlalchemy import select

from http_fixtures import browser as browser, register
from link42_api import database, main, models, schemas
from link42_api.routes import nodes
from link42_api.task_lifecycle import apply_task_outcome
from link42_common.connection_types import WIREGUARD_SAFE_RENAME, WIREGUARD_TASKS as WG
from link42_common.time import utc_now
from test_managed_link_lifecycle import complete, create, db as db, options, queue
from test_wireguard_rename_http import confirm, poll, prepare, report


def pending(db, node_id):
    return list(db.scalars(select(models.AgentTask).where(
        models.AgentTask.node_id == node_id, models.AgentTask.status == "pending",
    ).order_by(models.AgentTask.id)))


@pytest.mark.parametrize("compatible", [False, True])
def test_stop_before_rename_claim_cancels_entire_plan_and_allows_retry(browser, compatible):
    agent, path, plan = prepare(browser, compatible=compatible)
    for _ in range(2):
        browser.post(path + "/stop").raise_for_status()
    with database.SessionLocal() as session:
        original = session.get(models.ChangePlan, int(plan.rsplit("/", 1)[1]))
        assert len(original.tasks) == (1 if compatible else 3)
        assert {item.status for item in original.tasks} == {"cancelled"}
    stop, = poll(browser, agent)
    assert stop["type"] == WG.stop and stop["payload"]["interface_name"] == "wg0"
    assert "depends_on_task_id" not in stop["payload"]
    report(browser, agent, stop, "succeeded")
    assert not poll(browser, agent)
    retry = confirm(browser, path)
    if not compatible:
        for action in (WG.stop, WG.delete_config):
            cleanup, = poll(browser, agent)
            assert cleanup["type"] == action and cleanup["payload"]["interface_name"] == "wg0"
            report(browser, agent, cleanup, "succeeded")
    apply, = poll(browser, agent)
    assert apply["type"] == WG.apply_config and apply["payload"]["interface_name"] == "wg1"
    report(browser, agent, apply, "succeeded", rename_cleanup={"confirmed": True, "previous_interface_name": "wg0"})
    assert browser.get(retry).json()["status"] == "succeeded"
    assert browser.get(path).json()["runtime_status"] == "running"


@pytest.mark.parametrize("compatible", [False, True])
def test_stop_during_claimed_start_uses_the_file_that_was_started(browser, compatible):
    agent, path, _ = prepare(browser, stopped=True, compatible=compatible)
    browser.post(path + "/stop").raise_for_status()
    assert not poll(browser, agent)
    browser.post(path + "/start").raise_for_status()
    start, = poll(browser, agent)
    assert start["type"] == WG.start and start["payload"]["interface_name"] == "wg0"
    browser.post(path + "/stop").raise_for_status()
    assert not poll(browser, agent)
    report(browser, agent, start, "succeeded")
    stop, = poll(browser, agent)
    assert stop["type"] == WG.stop and stop["payload"]["interface_name"] == "wg0"
    assert stop["payload"]["depends_on_task_id"] == start["id"]
    report(browser, agent, stop, "succeeded")
    assert browser.get(path).json()["runtime_status"] == "stopped"


@pytest.mark.parametrize("stage", ["stop", "delete", "deleted"])
def test_legacy_rename_interrupted_after_claim_never_releases_or_redeletes_a_live_name(browser, stage):
    agent, path, _ = prepare(browser, compatible=False)
    claimed, = poll(browser, agent)
    assert claimed["type"] == WG.stop
    if stage != "stop":
        report(browser, agent, claimed, "succeeded")
        claimed, = poll(browser, agent)
        assert claimed["type"] == WG.delete_config
    if stage == "deleted":
        report(browser, agent, claimed, "succeeded")
    browser.post(path + "/stop").raise_for_status()
    if stage != "deleted":
        report(browser, agent, claimed, "succeeded")
    assert not poll(browser, agent)
    assert browser.get(path).json()["runtime_status"] == "stopped"
    confirm(browser, path)
    retry, = poll(browser, agent)
    if stage == "stop":
        assert retry["type"] == WG.stop and retry["payload"]["interface_name"] == "wg0"
    else:
        assert retry["type"] == WG.apply_config and "previous_interface_name" not in retry["payload"]


@pytest.mark.parametrize("uci", [False, True])
def test_created_draft_cannot_claim_an_unrelated_node_file(browser, uci):
    agent = register(browser, capabilities=["service:openwrt-uci"] if uci else [])
    item = browser.post("/api/nodes/1/wireguard/configs", json={"name": "existing"}).raise_for_status().json()
    path = f"/api/wireguard/configs/{item['id']}"
    assert browser.post(path + "/refresh-status").raise_for_status().json()["runtime_status"] == "stopped"
    assert browser.post(path + "/refresh-deployed").status_code == 409
    assert browser.post(path + "/start").status_code == 400
    browser.patch(path, json={"name": "another"}).raise_for_status()
    browser.delete(path, params={"delete_node_config": True}).raise_for_status()
    assert not poll(browser, agent)


def test_unclaimed_managed_deployment_cannot_delete_unrelated_files(db):
    left, right = create(db)
    settings = {**options(), "local_interface_name": "new1", "peer_interface_name": "new2"}
    main.update_managed_link(left, schemas.ManagedLinkUpdate(**settings), db)
    for node in (1, 2):
        task, = pending(db, node)
        assert task.type == WG.apply_config and task.payload["interface_name"] == f"new{node}"
        assert "previous_interface_name" not in task.payload
    main.stop_managed_link(right, db)
    main.delete_managed_link(left, db, delete_node_config=True)
    tasks = list(db.scalars(select(models.AgentTask)))
    assert len(tasks) == 2 and all(t.status == "cancelled" and t.type == WG.apply_config for t in tasks)


@pytest.mark.parametrize("managed", [True, False])
def test_legacy_undeployed_rename_draft_cannot_authorize_cleanup(db, managed):
    if managed:
        left, _ = create(db)
        item = db.get(models.WireGuardInterface, left)
    else:
        item = main.create_interface(1, schemas.InterfaceCreate(
            name="wg1", peer={"public_key": "peer", "allowed_ips": ["10.0.0.2/32"]},
        ), db)
    item.extras = {"config_instance": item.extras["config_instance"], "previous_interface_name": "external"}
    db.commit()
    if managed:
        main.update_managed_link(item.id, schemas.ManagedLinkUpdate(**options()), db)
    else:
        plan = main.plan_apply(item.id, db)
        main.confirm_change_plan(plan.id, db)
    task, = pending(db, 1)
    assert task.type == WG.apply_config and task.payload["interface_name"] == "wg1"
    assert "previous_interface_name" not in task.payload and "previous_interface_name" not in item.extras


def test_only_the_successfully_deployed_side_can_be_stopped_and_removed(db):
    left, right = create(db)
    for node_id, status in ((1, "succeeded"), (2, "failed")):
        task, = pending(db, node_id)
        task.status = status
        db.flush()
        apply_task_outcome(db, task)
    db.commit()
    main.stop_managed_link(right, db)
    assert [t.type for t in pending(db, 1)] == [WG.stop]
    assert not pending(db, 2)
    complete(db)
    main.delete_managed_link(left, db, delete_node_config=True)
    assert [t.type for t in pending(db, 1)] == [WG.delete_config]
    assert not pending(db, 2)


def test_mixed_nodes_cancel_rename_and_restart_against_the_correct_baselines(db):
    left, right = create(db)
    complete(db)
    node = db.get(models.Node, 2)
    node.agent_capabilities = [*node.agent_capabilities, WIREGUARD_SAFE_RENAME]
    db.commit()
    settings = {**options(), "local_interface_name": "new1", "peer_interface_name": "new2"}
    main.update_managed_link(left, schemas.ManagedLinkUpdate(**settings), db)
    previous = pending(db, 1) + pending(db, 2)
    assert [t.type for t in previous] == [WG.stop, WG.delete_config, WG.apply_config, WG.apply_config]
    main.stop_managed_link(right, db)
    assert all(t.status == "cancelled" for t in previous)
    for node_id in (1, 2):
        task, = pending(db, node_id)
        assert task.type == WG.stop and task.payload["interface_name"] == f"wg{node_id}"
    complete(db)
    main.start_managed_link(left, db)
    assert [t.type for t in pending(db, 1)] == [WG.stop, WG.delete_config, WG.apply_config]
    apply, = pending(db, 2)
    assert apply.type == WG.apply_config and apply.payload["rename_with_rollback"] is True
    assert apply.payload["previous_interface_name"] == "wg2"


def retire(db, retired):
    db.get(models.Node, retired).last_seen_at = utc_now() - timedelta(days=1)
    db.commit()
    preview = nodes.preview_node_retirement(retired, db)
    nodes.retire_node(retired, schemas.NodeRetirementConfirmation(name=preview.name, revision=preview.revision), db)
    return db.scalars(select(models.WireGuardInterface)).one()


@pytest.mark.parametrize("plugin", ["udp2raw", "mimic"])
@pytest.mark.parametrize("survivor", [1, 2])
def test_retirement_preserves_only_the_binding_and_later_stops_the_right_instance(db, plugin, survivor):
    create(db, plugin)
    complete(db)
    original = queue(db, survivor)
    prefix = f"middleware.{plugin}."
    field = "mode" if plugin == "udp2raw" else "bind_interface"
    target = {key: original[prefix + "apply"].payload[key] for key in ("instance", "plugin", field)}
    item = retire(db, 3 - survivor)
    assert item.source == "created" and item.extras["retained_middleware"] == target
    assert "middleware" not in item.extras and "known-secret" not in str(item.extras)
    assert not pending(db, survivor)
    for _ in range(2):
        main.stop_interface(item.id, db)
    wg, proxy = pending(db, survivor)
    assert wg.type == WG.stop and proxy.type == prefix + "stop"
    assert proxy.payload["depends_on_task_id"] == wg.id
    complete(db)
    main.start_interface(item.id, db)
    restart, start = pending(db, survivor)
    assert restart.type == prefix + "start" and start.type == WG.start
    assert start.payload["depends_on_task_id"] == restart.id
    complete(db)
    main.stop_interface(item.id, db)
    complete(db)
    main.delete_interface(item.id, db, delete_node_config=True)
    stop, delete, remove = pending(db, survivor)
    assert [stop.type, delete.type, remove.type] == [prefix + "stop", prefix + "delete", WG.delete_config]
    assert delete.payload["depends_on_task_id"] == stop.id and remove.payload["depends_on_task_id"] == delete.id
    for task in (proxy, restart, stop, delete):
        assert {key: task.payload[key] for key in target} == target
        assert "password" not in task.payload


@pytest.mark.parametrize("action", ["stop", "forget", "delete"])
def test_retirement_keeps_survivor_queue_until_explicit_action(db, action):
    create(db, "udp2raw")
    initial = pending(db, 2)
    item = retire(db, 1)
    assert pending(db, 2) == initial
    if action == "stop":
        main.stop_interface(item.id, db)
        assert [task.type for task in pending(db, 2)] == ["middleware.udp2raw.stop"]
    else:
        item.runtime_status = "stopped"
        db.commit()
        main.delete_interface(item.id, db, delete_node_config=action == "delete")
        expected = ["middleware.udp2raw.stop", "middleware.udp2raw.delete"] if action == "delete" else []
        assert [task.type for task in pending(db, 2)] == expected
    assert all(task.status == "cancelled" for task in initial)


@pytest.mark.parametrize("plugin", ["udp2raw", "mimic"])
@pytest.mark.parametrize("reverse_key", [True, False])
def test_retirement_recovers_legacy_binding_with_missing_peer_reference(db, plugin, reverse_key):
    left, right = create(db, plugin)
    complete(db)
    survivor = db.get(models.WireGuardInterface, right)
    survivor.peers[0].peer_interface_id = None
    retired = db.get(models.WireGuardInterface, left)
    if not reverse_key:
        retired.peers[0].peer_interface_id = None
    survivor.extras = {
        **{k: v for k, v in survivor.extras.items() if k != "managed_endpoint"},
        "middleware": retired.extras["middleware"],
    }
    db.commit()
    item = retire(db, 1)
    main.stop_interface(item.id, db)
    original = queue(db, 2)[f"middleware.{plugin}.apply"]
    stop = queue(db, 2)[f"middleware.{plugin}.stop"]
    field = "mode" if plugin == "udp2raw" else "bind_interface"
    assert stop.payload["instance"] == original.payload["instance"]
    assert stop.payload[field] == original.payload[field]


def test_retired_survivor_waits_for_claimed_middleware_write(db):
    create(db, "mimic")
    apply = queue(db, 1)["middleware.mimic.apply"]
    apply.status, apply.started_at = "running", utc_now()
    db.commit()
    item = retire(db, 2)
    main.stop_interface(item.id, db)
    stop, = pending(db, 1)
    assert stop.type == "middleware.mimic.stop" and stop.payload["depends_on_task_id"] == apply.id
    assert stop.payload["continue_after_dependency_failure"] is True
