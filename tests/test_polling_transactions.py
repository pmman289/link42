"""用独立 SQLite 会话交错轮询和管理员操作，覆盖获取写锁之前的竞态。"""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import timedelta
from threading import Barrier

import pytest
from control_fixtures import IDENTITY, prepare_upgrade_release
from control_fixtures import db as db
from fastapi import HTTPException
from link42_api import database, models, node_runtime, schemas
from link42_api.routes import agent, nodes
from link42_api.task_lifecycle import AGENT_TASK_RUNNING_TIMEOUT
from link42_common.agent_protocol import AGENT_TASK_BATCH_LIMIT
from link42_common.security import hash_token
from link42_common.time import utc_now
from sqlalchemy import create_engine, event, select
from sqlalchemy.orm import sessionmaker


def poll(db, **metadata):
    request = schemas.AgentPollRequest(**IDENTITY, **metadata)
    return [task.id for task in agent.agent_poll(request, db).tasks]


@pytest.fixture
def sessions(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'poll.db'}")
    event.listen(engine, "connect", database.configure_sqlite_connection)
    factory = sessionmaker(engine, autoflush=False)
    try:
        database.Base.metadata.create_all(engine)
        with factory.begin() as db:
            db.add(models.Node(
                name="node", status="offline", agent_token_hash=hash_token(IDENTITY["token"]),
                agent_version="0.6.34", agent_capabilities=["wireguard", "agent.self_upgrade"],
                agent_update_status="ok",
            ))
        yield factory
    finally:
        engine.dispose()


def after_prefetch(monkeypatch, action):
    original = agent.prefetch_task_candidates

    def intercept(*args):
        pages = original(*args)
        action()
        return pages

    monkeypatch.setattr(agent, "prefetch_task_candidates", intercept)


@contextmanager
def captured_sql(db):
    statements = []

    def count(_connection, _cursor, statement, *_):
        statements.append(statement)

    engine = db.get_bind()
    event.listen(engine, "before_cursor_execute", count)
    try:
        yield statements
    finally:
        event.remove(engine, "before_cursor_execute", count)


@pytest.mark.parametrize("node_id", [1, 999])
def test_invalid_credentials_never_take_the_write_lock_or_read_task_contents(db, node_id):
    db.add(models.AgentTask(node_id=1, type="wireguard.status"))
    db.commit()
    with captured_sql(db) as statements:
        for handler in (agent.agent_poll, agent.agent_link_monitor_poll):
            statements.clear()
            with pytest.raises(HTTPException) as error:
                handler(schemas.AgentPollRequest(node_id=node_id, token="wrong"), db)
            assert error.value.status_code == 401
            assert len(statements) == 1 and statements[0].startswith("SELECT")
            assert "agent_tasks.payload" not in statements[0]


@pytest.mark.parametrize("endpoint", ["register", "heartbeat", "poll", "result", "monitor_poll", "monitor_result"])
def test_rotation_between_verification_and_write_prevents_every_agent_mutation(sessions, monkeypatch, endpoint):
    with sessions.begin() as db:
        db.add(models.AgentTask(node_id=1, type="wireguard.status", status="running", started_at=utc_now()))
        db.add(models.LinkMonitor(node_id=1, name="monitor", target_host="192.0.2.3"))

    verify = node_runtime.verify_token

    def rotate_after_verify(token, digest):
        assert verify(token, digest)
        with sessions() as admin:
            nodes.rotate_agent_token(1, admin)
        return True

    monkeypatch.setattr(node_runtime, "verify_token", rotate_after_verify)
    with sessions() as db, pytest.raises(HTTPException) as error:
        if endpoint == "register":
            agent.agent_register(schemas.AgentRegisterRequest(**IDENTITY, hostname="unexpected"), db)
        elif endpoint == "heartbeat":
            agent.agent_heartbeat(schemas.AgentHeartbeatRequest(**IDENTITY, capabilities=[]), db)
        elif endpoint == "poll":
            poll(db)
        elif endpoint == "result":
            agent.agent_task_result(1, schemas.AgentTaskResultRequest(**IDENTITY, status="succeeded"), db)
        elif endpoint == "monitor_poll":
            agent.agent_link_monitor_poll(schemas.AgentPollRequest(**IDENTITY), db)
        else:
            result = schemas.AgentLinkMonitorResultItem(monitor_id=1, success=True, latency_ms=5)
            agent.agent_link_monitor_result(schemas.AgentLinkMonitorResultRequest(**IDENTITY, results=[result]), db)
    assert error.value.status_code == 401
    with sessions() as db:
        node = db.get(models.Node, 1)
        assert node.last_seen_at is None and node.hostname is None and "wireguard" in node.agent_capabilities
        assert db.get(models.AgentTask, 1).status == "running"
        assert db.get(models.LinkMonitor, 1).next_due_at is None
        assert db.scalar(select(models.LinkMonitorSample)) is None


@pytest.mark.parametrize("change", ["rotate", "retire", "replace"])
@pytest.mark.parametrize("fallback", [False, True])
def test_old_agent_cannot_touch_heartbeat_or_tasks_after_identity_change(sessions, monkeypatch, change, fallback):
    with sessions.begin() as db:
        if fallback:
            monkeypatch.setattr(db.get_bind().dialect, "update_returning", False)
        db.add(models.AgentTask(node_id=1, type="wireguard.status", deadline_at=utc_now()))

    def change_identity():
        with sessions() as admin:
            if change == "rotate":
                nodes.rotate_agent_token(1, admin)
                return
            preview = nodes.preview_node_retirement(1, admin)
            nodes.retire_node(1, preview, admin)
            if change == "replace":
                admin.add(models.Node(id=1, name="node", status="offline", agent_token_hash=hash_token("new")))
                admin.flush()
                admin.add(models.AgentTask(id=1, node_id=1, type="wireguard.status"))
                admin.commit()

    after_prefetch(monkeypatch, change_identity)
    with sessions() as agent_db, pytest.raises(HTTPException) as error:
        poll(agent_db, agent_version="0.7.0")
    assert error.value.status_code == 401 and error.value.detail == "invalid agent credentials"
    with sessions() as db:
        node = db.get(models.Node, 1)
        task = db.get(models.AgentTask, 1)
        if change == "retire":
            assert node is None and task is None
        else:
            assert node.status == "offline" and node.last_seen_at is None and node.agent_version != "0.7.0"
            assert task.status == "pending" and task.result is None


@pytest.mark.parametrize("change", ["staged", "restarting", "capabilities", "unsupported", "query"])
def test_dispatch_rechecks_upgrade_capabilities_and_queue_after_prefetch(sessions, monkeypatch, change):
    with sessions.begin() as db:
        db.add(models.AgentTask(node_id=1, type="wireguard.status"))

    def change_state():
        with sessions.begin() as writer:
            node = writer.get(models.Node, 1)
            if change in {"staged", "restarting"}:
                node.agent_update_status = change
                writer.add(models.AgentTask(
                    node_id=1, type="agent.self_upgrade", status="succeeded",
                    payload={"target_version": "0.7.0"}, finished_at=utc_now(),
                ))
            elif change == "capabilities":
                node.agent_capabilities = []
            elif change == "unsupported":
                writer.get(models.AgentTask, 1).type = "node_plugin.bird.read"
            else:
                writer.get(models.AgentTask, 1).queue = "query"

    after_prefetch(monkeypatch, change_state)
    with sessions() as db:
        assert poll(db) == []
        assert db.get(models.AgentTask, 1).status != "running"
        node = db.get(models.Node, 1)
        assert node.status == "online" and node.last_seen_at is not None
        if change in {"staged", "restarting"}:
            assert node.agent_update_status == change


@pytest.mark.parametrize("first", ["agent.self_upgrade", "wireguard.start_interface"])
def test_two_polls_preserve_upgrade_and_device_exclusivity(sessions, monkeypatch, tmp_path, first):
    with sessions.begin() as db:
        db.get(models.Node, 1).agent_version = "0.7.0"
        payload = (
            prepare_upgrade_release(db, tmp_path, monkeypatch, "0.7.1")
            if first == "agent.self_upgrade" else {"interface_id": 4}
        )
        db.add_all([
            models.AgentTask(node_id=1, type=first, payload=payload),
            models.AgentTask(node_id=1, type="wireguard.stop_interface", payload={"interface_id": 4}),
        ])
    barrier = Barrier(2, timeout=10)
    after_prefetch(monkeypatch, barrier.wait)

    def worker(_):
        with sessions() as db:
            return poll(db)

    with ThreadPoolExecutor(max_workers=2) as workers:
        assert sorted(workers.map(worker, range(2))) == [[], [1]]
    with sessions() as db:
        states = db.scalars(select(models.AgentTask.status).order_by(models.AgentTask.id)).all()
        assert states == ["running", "pending"]


def test_running_and_pending_timeouts_are_global_to_the_node_and_share_one_cutoff(db, monkeypatch):
    now = utc_now() + timedelta(minutes=1)
    monkeypatch.setattr(agent, "AGENT_TASK_POLL_SCAN_LIMIT", 1)
    monkeypatch.setattr(agent, "utc_now", lambda: now)
    running = models.AgentTask(
        node_id=1, type="wireguard.status", status="running", created_at=now - AGENT_TASK_RUNNING_TIMEOUT,
    )
    active = models.AgentTask(
        node_id=1, type="wireguard.status", status="running", started_at=now, deadline_at=now,
    )
    ready = models.AgentTask(node_id=1, type="wireguard.status")
    pending = models.AgentTask(node_id=1, type="gre.status", deadline_at=now)
    db.add_all([running, active, ready, pending])
    db.commit()
    assert poll(db) == [ready.id]
    assert running.status == pending.status == "failed"
    assert running.finished_at == pending.finished_at == ready.started_at == now
    assert running.result["timeout_seconds"] == int(AGENT_TASK_RUNNING_TIMEOUT.total_seconds())
    assert pending.result["error_code"] == "task_timeout"
    assert active.status == "running"


def test_expired_first_page_keeps_priority_and_protocol_batch_limit(db, monkeypatch):
    monkeypatch.setattr(agent, "AGENT_TASK_POLL_SCAN_LIMIT", 2)
    db.add_all(models.AgentTask(
        node_id=1, type="wireguard.status", priority=1, deadline_at=utc_now(),
    ) for _ in range(2))
    jobs = [
        models.AgentTask(node_id=1, type="wireguard.status", priority=priority)
        for priority in (100, 60, 50, 25, 50, 40, 50)
    ]
    db.add_all(jobs)
    db.commit()
    expected = [item.id for item in sorted(jobs, key=lambda task: (task.priority, task.id))]
    assert poll(db) == expected[:AGENT_TASK_BATCH_LIMIT]
    assert poll(db) == expected[AGENT_TASK_BATCH_LIMIT:]


def test_late_failure_rolls_back_heartbeat_expirations_and_claims(sessions, monkeypatch):
    with sessions.begin() as db:
        db.add_all([
            models.AgentTask(node_id=1, type="wireguard.status", deadline_at=utc_now()),
            models.AgentTask(node_id=1, type="wireguard.status"),
        ])

    def interrupt(_):
        raise RuntimeError("after claim")

    monkeypatch.setattr(agent, "summarize_agent_task", interrupt)
    with sessions() as db, pytest.raises(RuntimeError, match="after claim"):
        poll(db)
    with sessions() as db:
        assert db.get(models.Node, 1).last_seen_at is None
        assert db.scalars(select(models.AgentTask.status)).all() == ["pending", "pending"]


@pytest.mark.parametrize("fallback", [False, True])
def test_idle_poll_and_one_claim_skip_unnecessary_queries(db, monkeypatch, fallback):
    db.get(models.Node, 1).agent_update_status = "ok"
    db.commit()
    engine = db.get_bind()
    if fallback:
        monkeypatch.setattr(engine.dialect, "update_returning", False)
    with captured_sql(db) as statements:
        limit = 2 if engine.dialect.update_returning else 3
        assert poll(db) == []
        assert len(statements) <= limit
        assert any(sql.startswith("UPDATE nodes") for sql in statements)
        db.add(models.AgentTask(node_id=1, type="wireguard.status"))
        db.commit()
        statements.clear()
        assert poll(db) == [1]
        # 多一次候选预读、一次正文复查和一次有条件领取。旧 SQLite 另需同步会话。
        assert len(statements) <= limit + (3 if engine.dialect.update_returning else 4)
