"""只使用本地 SQLite 和虚构的 Agent 回执，绝不执行升级资产。"""

from datetime import timedelta
from uuid import uuid4

import pytest
from control_fixtures import IDENTITY, UPGRADE_PLATFORM, prepare_upgrade_release
from control_fixtures import db as db
from fastapi import HTTPException
from link42_api import database, models, schemas, upgrade_batches
from link42_api.routes import agent, upgrade_batches as routes, upgrades
from link42_api.schemas.upgrade_batches import UpgradeBatchAction, UpgradeBatchStart, UpgradeChoice
from link42_common.security import hash_token
from link42_common.time import utc_now
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

TARGET = "0.7.1"
CURRENT = "0.7.0"
Node = models.Node
Task = models.AgentTask


@pytest.fixture
def fleet(db, tmp_path, monkeypatch):
    prepare_upgrade_release(db, tmp_path, monkeypatch, TARGET)
    first = db.get(Node, 1)
    first.agent_version = CURRENT
    for number in range(2, 5):
        db.add(Node(
            name=f"香港 {number}", status="online", last_seen_at=utc_now(),
            agent_version=CURRENT, agent_capabilities=["agent.self_upgrade"],
            agent_platform=UPGRADE_PLATFORM.copy(), agent_token_hash=first.agent_token_hash,
        ))
    db.commit()
    monkeypatch.setattr(database, "SessionLocal", sessionmaker(bind=db.get_bind(), autoflush=False))
    return db


def request_for(db, ids=(1, 2, 3, 4), size=1):
    plan = routes.upgrade_overview(db)
    options = {item.node_id: item for item in plan.nodes}
    return UpgradeBatchStart(
        request_id=uuid4().hex, target_version=plan.target_version, batch_size=size,
        nodes=[UpgradeChoice(node_id=i, revision=options[i].revision) for i in ids],
    )


def tick(db, batch):
    # 独立会话，无浏览器及原请求上下文。控制器重启只从数据库恢复。
    db.rollback()
    upgrade_batches.advance_batches()
    return routes.get_upgrade_batch(batch.id, db)


def control(db, batch, action):
    return routes.control_upgrade_batch(
        batch.id, UpgradeBatchAction(action=action, revision=batch.revision), db,
    )


def statuses(batch):
    return [m.status for m in batch.members]


def identity(node_id):
    return {**IDENTITY, "node_id": node_id}


def claim(db, node_id):
    tasks = agent.agent_poll(schemas.AgentPollRequest(**identity(node_id)), db).tasks
    assert len(tasks) == 1 and tasks[0].type == "agent.self_upgrade"
    return db.get(Task, tasks[0].id)


def report(db, task, status="staged"):
    body = schemas.AgentTaskResultRequest(
        **identity(task.node_id), status="succeeded", result={"status": status},
    )
    assert agent.agent_task_result(task.id, body, db) == {"status": "recorded"}


def heartbeat(db, task, version=TARGET, **changes):
    receipt = {
        "upgrade_id": task.payload["upgrade_id"], "target_version": TARGET, "status": "healthy", **changes,
    }
    payload = schemas.AgentHeartbeatRequest(
        **identity(task.node_id), agent_version=version, platform={**UPGRADE_PLATFORM, "agent_upgrade": receipt},
    )
    assert agent.agent_heartbeat(payload, db) == {"status": "ok"}


def test_plan_classifies_independently_without_writing_tasks(fleet):
    fleet.get(Node, 2).agent_version = "0.6.28"
    fleet.get(Node, 3).agent_version = TARGET
    fleet.get(Node, 4).last_seen_at = utc_now() - timedelta(hours=1)
    fleet.commit()
    plan = routes.upgrade_overview(fleet)
    assert [entry.mode for entry in plan.nodes] == ["ready", "manual", "current", "offline"]
    assert not list(fleet.scalars(select(Task)))
    assert "controller.test" not in plan.model_dump_json()
    assert "manual_command" not in plan.model_dump_json()
    assert plan.recent == []
    with pytest.raises(HTTPException) as failure:
        routes.start_upgrade_batch(request_for(fleet), fleet)
    assert failure.value.status_code == 409
    assert not list(fleet.scalars(select(Task)))


def test_first_wave_only_and_retry_uses_same_request_and_task(fleet):
    request = request_for(fleet, ids=(4, 2, 1), size=2)
    start = routes.start_upgrade_batch(request, fleet)
    assert statuses(start) == ["queued", "queued", "waiting"]
    assert routes.start_upgrade_batch(request, fleet) == start
    assert [task.node_id for task in fleet.scalars(select(Task).order_by(Task.id))] == [4, 2]
    assert all(item not in start.model_dump_json() for item in (
        "controller.test", "upgrade_id", "token", "sha256", request.nodes[0].revision,
    ))
    assert [n.mode for n in routes.upgrade_overview(fleet).nodes] == ["busy", "busy", "ready", "busy"]
    single = upgrades.get_agent_upgrade_plan(1, db=fleet)
    assert single.upgrade_mode == "unavailable" and "批量升级" in single.reason
    assert not single.manual_command
    with pytest.raises(HTTPException) as conflict:
        routes.start_upgrade_batch(request.model_copy(update={"batch_size": 1}), fleet)
    assert conflict.value.status_code == 409
    with pytest.raises(HTTPException) as conflict:
        routes.start_upgrade_batch(request_for(fleet, ids=(3,)), fleet)
    assert conflict.value.status_code == 409
    with pytest.raises(HTTPException) as conflict:
        upgrades.request_agent_upgrade(1, schemas.AgentUpgradeRequest(), fleet)
    assert conflict.value.status_code == 409


def test_restart_receipts_gate_each_wave_and_survive_new_sessions(fleet):
    request = request_for(fleet, size=2)
    batch = routes.start_upgrade_batch(request, fleet)
    left, right = claim(fleet, 1), claim(fleet, 2)
    assert statuses(tick(fleet, batch)) == ["running", "running", "waiting", "waiting"]
    report(fleet, left)
    heartbeat(fleet, left, upgrade_id="ff" * 16)
    heartbeat(fleet, right)
    partial = tick(fleet, batch)
    assert statuses(partial) == ["confirming", "succeeded", "waiting", "waiting"]
    assert tick(fleet, batch).revision == partial.revision
    heartbeat(fleet, left)
    assert statuses(tick(fleet, batch)) == ["succeeded", "succeeded", "queued", "queued"]
    for index in (3, 4):
        task = claim(fleet, index)
        report(fleet, task)
        heartbeat(fleet, task)
    end = tick(fleet, batch)
    assert end.status == "completed" and statuses(end) == ["succeeded"] * 4
    assert routes.start_upgrade_batch(request, fleet) == end
    assert routes.upgrade_overview(fleet).recent[0].status == "completed"
    assert fleet.get(models.AgentUpgradeBatch, batch.id).active_slot is None


def test_pause_does_not_interrupt_running_tasks_and_rejects_stale_actions(fleet):
    batch = routes.start_upgrade_batch(request_for(fleet), fleet)
    job = claim(fleet, 1)
    paused = control(fleet, batch, "pause")
    assert paused.status == "paused"
    with pytest.raises(HTTPException) as stale:
        control(fleet, batch, "stop")
    assert stale.value.status_code == 409
    heartbeat(fleet, job)
    paused = tick(fleet, batch)
    assert paused.status == "paused" and statuses(paused) == ["succeeded"] + ["waiting"] * 3
    resumed = control(fleet, paused, "resume")
    assert statuses(resumed) == ["succeeded", "queued", "waiting", "waiting"]
    assert resumed.status == "running"


def test_stop_only_cancels_unclaimed_work_and_drains_claimed_tasks(fleet):
    batch = routes.start_upgrade_batch(request_for(fleet, size=2), fleet)
    task = claim(fleet, 1)
    stopped = control(fleet, batch, "stop")
    assert stopped.status == "stopping" and statuses(stopped) == ["running"] + ["cancelled"] * 3
    assert fleet.get(Task, stopped.members[1].task_id).status == "cancelled"
    assert fleet.get(Node, 2).agent_update_status == "cancelled"
    assert fleet.get(Node, 2).agent_last_error is None
    assert not agent.agent_poll(schemas.AgentPollRequest(**identity(2)), fleet).tasks
    report(fleet, task)
    assert tick(fleet, batch).status == "stopping"
    heartbeat(fleet, task)
    assert tick(fleet, batch).status == "stopped"
    retry = routes.start_upgrade_batch(request_for(fleet, (2, 3)), fleet)
    assert retry.id != batch.id and retry.status == "running"


@pytest.mark.parametrize("failure", ["timeout", "restarted", "rollback", "broken_task", "dropped_task", "failed"])
def test_failure_prevents_next_wave_until_explicit_resume(fleet, failure):
    batch = routes.start_upgrade_batch(request_for(fleet, ids=(1, 2)), fleet)
    if failure == "timeout":
        fleet.get(Task, batch.members[0].task_id).deadline_at = utc_now() - timedelta(seconds=1)
    elif failure == "broken_task":
        fleet.get(Task, batch.members[0].task_id).payload = {}
    elif failure == "dropped_task":
        fleet.delete(fleet.get(Task, batch.members[0].task_id))
    else:
        task = claim(fleet, 1)
        if failure == "rollback":
            heartbeat(fleet, task, version=CURRENT, status="rolled_back")
        elif failure == "failed":
            report(fleet, task, "failed")
        else:
            report(fleet, task)
            task.finished_at = utc_now() - timedelta(hours=1)
    fleet.commit()
    failed = tick(fleet, batch)
    assert failed.status == "paused" and statuses(failed) == ["failed", "waiting"]
    assert tick(fleet, batch).members[1].task_id is None
    assert statuses(control(fleet, failed, "resume")) == ["failed", "queued"]
    heartbeat(fleet, claim(fleet, 2))
    assert tick(fleet, batch).status == "failed"


@pytest.mark.parametrize("change", ["identity", "origin", "offline", "version", "busy", "removed"])
@pytest.mark.parametrize("when", ["before", "during"])
def test_revalidate_selected_nodes_before_and_during_rollout(fleet, change, when):
    request = request_for(fleet)
    if when == "during":
        batch = routes.start_upgrade_batch(request, fleet)
    node = fleet.get(Node, 2)
    if change == "identity":
        node.agent_token_hash = hash_token("rotated")
    elif change == "origin":
        node.agent_controller_url = "https://other.example"
    elif change == "offline":
        node.last_seen_at = utc_now() - timedelta(days=1)
    elif change == "version":
        node.agent_version = TARGET
    elif change == "busy":
        fleet.add(Task(node_id=2, type="middleware.install", payload={}))
    else:
        fleet.delete(node)
    fleet.commit()
    if when == "before":
        with pytest.raises(HTTPException) as stale:
            routes.start_upgrade_batch(request, fleet)
        assert stale.value.status_code == 409
        assert not list(fleet.scalars(select(models.AgentUpgradeBatch)))
    else:
        heartbeat(fleet, claim(fleet, 1))
        failed = tick(fleet, batch)
        assert failed.status == "paused" and statuses(failed) == ["succeeded", "failed", "waiting", "waiting"]
    assert not fleet.scalar(select(Task.id).where(Task.type == "agent.self_upgrade", Task.node_id > 1))


def test_request_limits_and_no_forced_upgrade(fleet):
    request = request_for(fleet, ids=(1,)).model_dump()
    for change in (
        {"nodes": []}, {"nodes": request["nodes"] * 2}, {"batch_size": 11}, {"batch_size": True},
        {"batch_size": 0}, {"force": True}, {"request_id": "untrusted"},
        {"nodes": [{"node_id": n + 1, "revision": "aa" * 32} for n in range(201)]},
    ):
        with pytest.raises(ValidationError):
            UpgradeBatchStart.model_validate({**request, **change})


@pytest.mark.parametrize("when", ["queued", "claimed", "poll"])
def test_changed_identity_never_releases_following_nodes(fleet, when):
    batch = routes.start_upgrade_batch(request_for(fleet), fleet)
    if when == "claimed":
        task = claim(fleet, 1)
    fleet.get(Node, 1).agent_token_hash = hash_token("new-identity")
    fleet.commit()
    if when == "poll":
        assert not agent.agent_poll(schemas.AgentPollRequest(node_id=1, token="new-identity"), fleet).tasks
    elif when == "claimed":
        assert statuses(tick(fleet, batch))[0] == "running"
        agent.agent_task_result(task.id, schemas.AgentTaskResultRequest(
            node_id=1, token="new-identity", status="succeeded", result={"status": "staged"},
        ), fleet)
    state = tick(fleet, batch)
    assert state.status == "paused" and statuses(state) == ["failed"] + ["waiting"] * 3
    assert fleet.get(Task, batch.members[0].task_id).status != "pending"


def test_resume_after_partial_preflight_failure_keeps_confirmed_wave_boundaries(fleet):
    fleet.add(Node(
        name="广州", status="online", last_seen_at=utc_now(), agent_version=CURRENT,
        agent_capabilities=["agent.self_upgrade"], agent_platform=UPGRADE_PLATFORM.copy(),
        agent_token_hash=fleet.get(Node, 1).agent_token_hash,
    ))
    fleet.commit()
    batch = routes.start_upgrade_batch(request_for(fleet, (1, 2, 3, 4, 5), 2), fleet)
    fleet.get(Node, 4).status = "offline"
    fleet.commit()
    for n in (1, 2):
        heartbeat(fleet, claim(fleet, n))
    state = tick(fleet, batch)
    assert state.status == "paused"
    assert statuses(state) == ["succeeded", "succeeded", "waiting", "failed", "waiting"]
    resumed = control(fleet, state, "resume")
    assert statuses(resumed)[2:] == ["queued", "failed", "waiting"]
    heartbeat(fleet, claim(fleet, 3))
    assert statuses(tick(fleet, batch))[-1] == "queued"



@pytest.mark.parametrize("manifest", ["not-json", '{"latest":"0.7.2","releases":{}}'])
def test_broken_or_replaced_release_pauses_without_consuming_any_waiting_member(fleet, tmp_path, manifest):
    batch = routes.start_upgrade_batch(request_for(fleet), fleet)
    heartbeat(fleet, claim(fleet, 1))
    path = tmp_path / "test-releases/manifest.json"
    original = path.read_bytes()
    path.write_text(manifest)
    state = tick(fleet, batch)
    assert state.status == "paused" and state.pause_reason
    assert statuses(state) == ["succeeded", "waiting", "waiting", "waiting"]
    plan = routes.upgrade_overview(fleet)
    assert plan.recent[0].id == state.id and plan.recent[0].status == "paused"
    assert bool(plan.issue) == (manifest == "not-json")
    path.write_bytes(original)
    resumed = control(fleet, state, "resume")
    assert not resumed.pause_reason and statuses(resumed)[1] == "queued"



@pytest.mark.parametrize("first", [True, False])
def test_queue_collision_rolls_back_entire_wave_without_dropping_other_members(fleet, monkeypatch, first):
    original = upgrade_batches.enqueue_node_task
    request = request_for(fleet, size=2)

    def conflict(db, task):
        if task.node_id == (2 if first else 4):
            raise HTTPException(status_code=409, detail="busy")
        return original(db, task)

    monkeypatch.setattr(upgrade_batches, "enqueue_node_task", conflict)
    if first:
        with pytest.raises(HTTPException):
            routes.start_upgrade_batch(request, fleet)
        assert not fleet.scalar(select(models.AgentUpgradeBatch.id))
        assert not fleet.scalar(select(Task.id))
        assert fleet.get(Node, 1).agent_update_status != "queued"
        return
    started = routes.start_upgrade_batch(request, fleet)
    for i in (1, 2):
        heartbeat(fleet, claim(fleet, i))
    paused = tick(fleet, started)
    assert paused.status == "paused" and paused.pause_reason
    assert statuses(paused) == ["succeeded", "succeeded", "waiting", "waiting"]
    assert not fleet.scalar(select(Task.id).where(Task.node_id > 2))
    assert fleet.get(Node, 3).agent_update_status != "queued"
    monkeypatch.setattr(upgrade_batches, "enqueue_node_task", original)
    assert statuses(control(fleet, paused, "resume")) == ["succeeded", "succeeded", "queued", "queued"]


def test_full_capacity_shares_catalog_and_database_reads(fleet, monkeypatch):
    from link42_api import upgrade_selection
    from sqlalchemy import event

    now = utc_now()
    token_hash = fleet.get(Node, 1).agent_token_hash
    fleet.add_all(Node(
        name=f"sample-{i}", agent_version=CURRENT, agent_capabilities=["agent.self_upgrade"],
        last_seen_at=now, status="online", agent_token_hash=token_hash, agent_platform=UPGRADE_PLATFORM.copy(),
    ) for i in range(5, 201))
    fleet.commit()
    original = upgrade_selection.load_agent_release_manifest
    catalogs = []
    statements = []

    def count():
        catalogs.append(True)
        return original()

    def watch(_conn, _cursor, statement, *_):
        if statement.startswith("SELECT"):
            statements.append(statement)

    monkeypatch.setattr(upgrade_selection, "load_agent_release_manifest", count)
    engine = fleet.get_bind()
    event.listen(engine, "before_cursor_execute", watch)
    try:
        request = request_for(fleet, range(1, 201), size=10)
    finally:
        event.remove(engine, "before_cursor_execute", watch)
    assert len(catalogs) == 1 and len(statements) <= 6
    batch = routes.start_upgrade_batch(request, fleet)
    assert batch.count == 200
    assert statuses(batch) == ["queued"] * 10 + ["waiting"] * 190
    assert len(list(fleet.scalars(select(Task.id)))) == 10
    stopped = control(fleet, batch, "stop")
    assert stopped.status == "stopped" and statuses(stopped) == ["cancelled"] * 200
