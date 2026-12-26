"""验证主控在任务失败、重传、乱序和配置替换时的事务语义。"""

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from link42_api import main, models, schemas
from link42_api.database import Base
from link42_common.connection_types import GRE_TASKS, WIREGUARD_TASKS
from link42_common.version import AGENT_VERSION


@pytest.fixture
def db(monkeypatch):
    """使用独立的 SQLite 数据库和真实的任务入队、回写逻辑。"""

    monkeypatch.setattr("link42_api.node_runtime.verify_token", lambda *_: True)
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine, autoflush=False) as session:
        node = models.Node(
            name="a", agent_token_hash="unused", agent_version=AGENT_VERSION,
            agent_capabilities=["wireguard", "gre"], status="online",
            last_seen_at=datetime.now(UTC).replace(tzinfo=None),
        )
        session.add(node)
        session.commit()
        yield session
    engine.dispose()


def make_target(db, protocol="wireguard", status="starting"):
    """为两种协议创建可执行任务的配置实例。"""

    if protocol == "wireguard":
        item = models.WireGuardInterface(node_id=1, name="wg0", runtime_status=status)
    else:
        item = models.ConnectionEndpoint(
            node_id=1, connection=models.Connection(protocol_type="gre", name="gre0"), role="local",
            interface_name="gre0", runtime_status=status,
        )
    db.add(item)
    db.flush()
    return item


def add_task(db, item, action, status="running", **fields):
    """构造已领取或排队中的真实配置任务。"""

    if isinstance(item, models.WireGuardInterface):
        task = main.create_interface_task(item, getattr(WIREGUARD_TASKS, action), fields)
    else:
        task = models.AgentTask(
            node_id=item.node_id, type=getattr(GRE_TASKS, action), payload={**main.gre_task_payload(item), **fields},
        )
    task.status = status
    db.add(task)
    db.flush()
    return task


def report(db, task, status="succeeded", **result):
    """模拟同一 Agent 上报指定任务的执行结果。"""

    main.agent_task_result(task.id, schemas.AgentTaskResultRequest(
        node_id=task.node_id, token="token", status=status, result=result,
    ), db)


def poll(db):
    """单轮领取受支持的任务。"""

    return main.agent_poll(schemas.AgentPollRequest(
        node_id=1, token="token", agent_version=AGENT_VERSION, capabilities=["wireguard", "gre"],
    ), db).tasks


@pytest.mark.parametrize("protocol", ["wireguard", "gre"])
@pytest.mark.parametrize("reason", ["reported", "timeout", "dependency", "invalid", "deadline"])
def test_failed_operation_leaves_transitional_state(db, protocol, reason):
    """失败、超时和依赖失败都需要结束启动中状态。"""

    item = make_target(db, protocol)
    task = add_task(db, item, "start")
    if reason == "timeout":
        task.started_at = datetime.now(UTC).replace(tzinfo=None) - timedelta(days=1)
    elif reason == "dependency":
        task.status = "pending"
        task.payload = {**task.payload, "depends_on_task_id": 999}
    elif reason == "deadline":
        task.status = "pending"
        task.deadline_at = datetime.now(UTC).replace(tzinfo=None) - timedelta(seconds=10)
    db.commit()
    if reason == "reported":
        report(db, task, "failed", error="start failed")
    elif reason == "invalid":
        with pytest.raises(main.HTTPException) as exc:
            report(db, task, items=list(range(2001)))
        assert exc.value.status_code == 400
    else:
        assert not poll(db)
    assert task.status == "failed"
    assert item.runtime_status == "failed"
    if protocol == "gre":
        assert item.connection.status == "failed"
        assert item.extras["last_error"]


@pytest.mark.parametrize("protocol", ["wireguard", "gre"])
@pytest.mark.parametrize("old_status", ["succeeded", "failed"])
def test_late_result_cannot_undo_newer_operation(db, protocol, old_status):
    """新停止操作完成后，旧启动成功或失败都不能再改写运行状态。"""

    item = make_target(db, protocol, status="stopping")
    old = add_task(db, item, "start")
    stop = add_task(db, item, "stop")
    db.commit()
    report(db, stop)
    report(db, old, old_status)
    assert item.runtime_status == "stopped"
    if protocol == "gre":
        assert item.connection.status == "stopped"
        assert not item.extras.get("last_error")


@pytest.mark.parametrize("action", ["read_config", "apply_config"])
def test_old_wireguard_result_cannot_replace_more_recent_success(db, action):
    """延迟到达的读取与部署结果都不能破坏新基线和未完成的改名信息。"""

    item = make_target(db)
    previous = add_task(db, item, action, config="old")
    newest = add_task(db, item, "apply_config", config="new")
    db.commit()
    report(db, newest)
    item.extras = {**item.extras, "previous_interface_name": "wg0"}
    item.name = "wg1"
    db.commit()
    report(db, previous, config="old")
    assert item.deployed_config == "new"
    assert item.extras["previous_interface_name"] == "wg0"


def test_running_apply_finishes_without_masking_pending_stop(db):
    """已领取的部署成功时仍需更新基线，但不能覆盖更新的停止意图。"""

    item = make_target(db, status="stopping")
    apply = add_task(db, item, "apply_config", config="applied")
    stop = add_task(db, item, "stop", "pending", depends_on_task_id=apply.id)
    db.commit()
    report(db, apply)
    assert item.deployed_config == "applied"
    assert item.runtime_status == "stopping"
    assert [t.id for t in poll(db)] == [stop.id]
    report(db, stop)
    assert item.runtime_status == "stopped"


@pytest.mark.parametrize("protocol", ["wireguard", "gre"])
def test_status_read_during_pending_control_does_not_end_transition(db, protocol):
    """查询可能排在控制任务之后，但结果在控制动作真正生效前返回。"""

    item = make_target(db, protocol)
    add_task(db, item, "start", "pending")
    status = add_task(db, item, "status")
    db.commit()
    report(db, status, runtime_status="stopped")
    assert item.runtime_status == "starting"


@pytest.mark.parametrize("blocker", ["capability", "dependency"])
def test_poll_reaches_ready_work_beyond_blocked_page(db, blocker):
    """前一页全部缺少能力或尚在等待时，后续任务仍然能被领取。"""

    parent = models.AgentTask(node_id=1, type="wireguard.apply_config", status="running")
    db.add(parent)
    db.flush()
    for _ in range(main.AGENT_TASK_POLL_SCAN_LIMIT + 1):
        db.add(models.AgentTask(
            node_id=1, type="node_plugin.bird.read" if blocker == "capability" else "wireguard.start_interface",
            payload={} if blocker == "capability" else {"depends_on_task_id": parent.id},
        ))
    ready = models.AgentTask(node_id=1, type="wireguard.status")
    db.add(ready)
    db.commit()
    assert [task.id for task in poll(db)] == [ready.id]


def test_replacement_does_not_steal_queued_cleanup(db):
    """SQLite 重用配置 ID 时，旧删除任务与新实例的同名任务互不覆盖。"""

    original = make_target(db, status="stopped")
    original_id = original.id
    assert main.enqueue_interface_task_once(db, original, WIREGUARD_TASKS.delete_config)
    db.delete(original)
    db.commit()
    replacement = make_target(db, status="stopped")
    assert replacement.id == original_id
    replacement.name = "wg-new"
    assert main.enqueue_interface_task_once(
        db, replacement, WIREGUARD_TASKS.delete_config, update_pending_payload=True,
    )
    db.commit()
    tasks = db.scalars(select(models.AgentTask).order_by(models.AgentTask.id)).all()
    assert [task.payload["interface_name"] for task in tasks] == ["wg0", "wg-new"]


def test_queue_after_running_waits_for_immutable_snapshot(db):
    """已领取任务执行期间的新版本只排队一次，并等待前一版本上报。"""

    item = make_target(db)
    running = add_task(db, item, "apply_config", config="first")
    for config in ("second", "third"):
        main.enqueue_interface_task_once(
            db, item, WIREGUARD_TASKS.apply_config, {"config": config},
            queue_after_running=True, update_pending_payload=True,
        )
    db.commit()
    assert running.payload["config"] == "first"
    assert not poll(db)
    report(db, running)
    tasks = poll(db)
    assert [task.payload["config"] for task in tasks] == ["third"]


def test_nested_insert_rolls_back_with_outer_unit_of_work(db):
    """仅有新增任务的事务在后续双端校验失败时，也不能留下半个部署。"""

    item = make_target(db)
    main.config_identity(item)
    db.commit()
    main.enqueue_interface_task_once(db, item, WIREGUARD_TASKS.start)
    db.rollback()
    assert db.scalar(select(models.AgentTask)) is None


@pytest.mark.parametrize("protocol", ["wireguard", "gre"])
@pytest.mark.parametrize("status", ["pending", "running"])
def test_deleted_instance_keeps_name_and_node_until_cleanup_completes(db, protocol, status):
    """任务还在操作旧设备时，不能把名称重新分配出去或删除节点队列。"""

    from fastapi import HTTPException

    target = make_target(db, protocol, "stopped")
    cleanup = add_task(db, target, "delete_config", status)
    name = cleanup.payload["interface_name"]
    db.delete(target)
    db.commit()
    with pytest.raises(HTTPException, match="interface name reserved") as conflict:
        main.create_interface(1, schemas.InterfaceCreate(name=name), db)
    assert conflict.value.status_code == 409
    db.rollback()
    with pytest.raises(HTTPException, match="unfinished connection tasks"):
        main.delete_node(1, db)
    assert db.get(models.Node, 1) is not None
    assert db.get(models.AgentTask, cleanup.id).status == status
    cleanup.status = "succeeded"
    db.commit()
    assert main.create_interface(1, schemas.InterfaceCreate(name=name), db).name == name


def test_gre_rename_reserves_previous_name_across_protocols(db):
    from fastapi import HTTPException

    endpoint = make_target(db, "gre")
    endpoint.extras = {**endpoint.extras, "previous_interface_name": "previous"}
    db.commit()
    with pytest.raises(HTTPException, match="pending rename"):
        main.create_interface(1, schemas.InterfaceCreate(name="previous"), db)


def test_non_mutating_task_does_not_reserve_a_deleted_name(db):
    item = make_target(db)
    add_task(db, item, "status", "pending")
    db.delete(item)
    db.commit()
    main.create_interface(1, schemas.InterfaceCreate(name="wg0"), db)


def test_start_cannot_pass_pending_cleanup_even_when_state_lags(db):
    from fastapi import HTTPException

    item = make_target(db, status="stopped")
    item.deployed_config = "[Interface]"
    add_task(db, item, "stop", "pending")
    db.commit()
    with pytest.raises(HTTPException, match="cleanup is still in progress"):
        main.start_interface(item.id, db)
    assert db.scalar(select(models.AgentTask.id).where(models.AgentTask.type == WIREGUARD_TASKS.start)) is None


@pytest.mark.parametrize(("states", "expected"), [
    (["running", "stopped"], "partial"), (["unknown", "stopped"], "unknown"),
    (["stopped", "stopped"], "stopped"), (["starting", "running"], "changing"),
])
def test_gre_aggregate_requires_both_endpoints_stopped(states, expected):
    item = models.Connection(endpoints=[models.ConnectionEndpoint(runtime_status=state) for state in states])
    assert main.gre_connection_status(item) == expected


@pytest.mark.parametrize("task_type", ["middleware.install", "agent.self_upgrade"])
@pytest.mark.parametrize("reason", ["timeout", "invalid", "reported", "cancelled"])
def test_failed_node_tasks_never_stay_queued(db, task_type, reason):
    node = db.get(models.Node, 1)
    node.agent_update_status = "queued"
    node.middleware_install_status = "mimic_installing"
    task = models.AgentTask(
        node_id=1, type=task_type, status="running", payload={"plugin": "mimic"},
        started_at=datetime.now(UTC).replace(tzinfo=None) - timedelta(hours=3),
    )
    db.add(task)
    db.commit()
    if reason == "timeout":
        assert main.expire_stale_running_agent_tasks(db, 1) == 1
        db.commit()
    elif reason == "invalid":
        with pytest.raises(main.HTTPException):
            report(db, task, data=list(range(2001)))
    else:
        report(db, task, "cancelled" if reason == "cancelled" else "failed", error="token=private-value")
    if task_type == "agent.self_upgrade":
        assert node.agent_update_status == "failed"
        assert node.agent_last_error and "private-value" not in node.agent_last_error
        main.update_agent_metadata(node, None, 1, [], {})
        assert node.agent_update_status == "failed"
        assert node.middleware_install_status == "mimic_installing"
    else:
        assert node.middleware_install_status == "mimic_failed"
        assert node.agent_update_status == "queued"


def test_out_of_order_node_update_result_does_not_undo_new_upgrade(db):
    node = db.get(models.Node, 1)
    older, newer = [
        models.AgentTask(node_id=1, type="agent.self_upgrade", status="running") for _ in range(2)
    ]
    db.add_all([older, newer])
    db.commit()
    main.agent_task_result(newer.id, schemas.AgentTaskResultRequest(
        node_id=1, token="token", status="succeeded", result={"status": "staged"},
    ), db)
    report(db, older, "failed", error="replaced")
    assert node.agent_update_status == "staged"
    assert node.agent_last_error is None


def make_query(db, *, state="running"):
    now = datetime.now(UTC).replace(tzinfo=None)
    key = models.IntegrationApiKey(
        name="lg", token_prefix="l42lg_demo", token_hash="hash", token_hint="hint",
        scopes=[main.LOOKING_GLASS_BIRD_ROUTE_SCOPE],
    )
    task = models.AgentTask(
        node_id=1, type="looking_glass.ping", queue="query", status=state,
        started_at=now - timedelta(seconds=40) if state != "pending" else None,
        deadline_at=now - timedelta(seconds=30),
    )
    db.add_all([key, task])
    db.flush()
    query = models.LookingGlassQuery(
        api_key_id=key.id, public_id="lgq_demo", node_id=1, request_fingerprint="example", operation="ping",
        agent_task_id=task.id, deadline_at=now - timedelta(seconds=1), expires_at=now + timedelta(minutes=9),
    )
    db.add(query)
    db.commit()
    return task, query, key


@pytest.mark.parametrize("state", ["pending", "running"])
@pytest.mark.parametrize("source", ["get", "poll"])
def test_looking_glass_timeout_releases_slot_and_rejects_late_success(db, state, source):
    task, query, key = make_query(db, state=state)
    if source == "get":
        result = main.get_looking_glass_query(query.public_id, key, db)
        assert result.status == "failed"
    else:
        assert not poll(db)
    assert task.status == "failed"
    assert query.status == "failed" and query.error_code == "query_timeout"
    with pytest.raises(main.HTTPException) as rejected:
        report(db, task, stdout="late")
    assert rejected.value.status_code == 409 and query.result is None


def test_looking_glass_result_received_after_deadline_cannot_restore_success(db):
    task, query, key = make_query(db)
    report(db, task, stdout="late")
    assert query.status == "failed" and query.error_code == "query_timeout"
    assert main.get_looking_glass_query(query.public_id, key, db).result is None


def test_query_completed_in_time_is_readable_after_deadline(db):
    task, query, key = make_query(db, state="succeeded")
    task.finished_at = query.deadline_at - timedelta(seconds=1)
    task.result = {"stdout": "completed"}
    db.commit()
    result = main.get_looking_glass_query(query.public_id, key, db)
    assert result.status == "succeeded" and result.result == task.result


def test_failed_dependency_keeps_only_bounded_diagnostics(db):
    target = make_target(db)
    dependency = add_task(db, target, "start", "failed")
    dependency.result = {"config": "sensitive", "error": "PrivateKey = sensitive", "raw": ["sensitive"] * 50}
    task = add_task(db, target, "apply_config", "pending", depends_on_task_id=dependency.id)
    db.commit()
    assert not poll(db)
    assert "sensitive" not in str(task.result)
    assert task.result["dependency_task_id"] == dependency.id


def test_poll_serializes_writes_only_within_one_configuration(db):
    """即使旧任务没有显式依赖，不能抢在同一设备的未确认写操作之前执行。"""

    wg = make_target(db)
    gre = make_target(db, "gre")
    first = add_task(db, wg, "start", "pending")
    second = add_task(db, wg, "apply_config", "pending", config="new")
    unrelated = add_task(db, gre, "start", "pending")
    db.commit()
    assert [task.id for task in poll(db)] == [first.id, unrelated.id]
    assert not poll(db)
    report(db, first)
    assert [task.id for task in poll(db)] == [second.id]
