"""检查链路监测的调度、批量统计、保留策略和读写开销。"""

from contextlib import contextmanager
from datetime import timedelta

import pytest
from sqlalchemy import create_engine, event, func, select, text
from sqlalchemy.orm import Session

from link42_api import main, models, schemas
from link42_api.database import Base
from link42_common.time import utc_now


@pytest.fixture
def db(monkeypatch):
    """保留真实数据库行为，避免访问任何运行中的节点。"""

    monkeypatch.setattr("link42_api.node_runtime.verify_token", lambda *_: True)
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine, autoflush=False) as session:
        session.add_all([
            models.Node(name=name, agent_token_hash="unused", status="online", last_seen_at=utc_now())
            for name in ("a", "b")
        ])
        session.commit()
        yield session
    engine.dispose()


@contextmanager
def count_selects(db):
    """按实际 SQL 语句次数检测逐条查询。"""

    statements = []

    def collect(_connection, _cursor, statement, _parameters, _context, _many):
        """收集普通 SELECT 和带窗口函数的查询。"""

        if statement.lstrip().upper().startswith(("SELECT", "WITH")):
            statements.append(statement)

    engine = db.get_bind()
    event.listen(engine, "before_cursor_execute", collect)
    try:
        yield statements
    finally:
        event.remove(engine, "before_cursor_execute", collect)


def test_poll_prioritizes_the_longest_overdue_monitor(db):
    """高频低编号监测不能占用每轮的全部十个名额。"""

    now = utc_now()
    for index in range(12):
        db.add(models.LinkMonitor(
            node_id=1, name=str(index), target_host=f"10.0.0.{index + 1}",
            interval_seconds=1, next_due_at=now - timedelta(seconds=index + 1),
        ))
    db.commit()
    request = schemas.AgentPollRequest(node_id=1, token="token")
    first = main.agent_link_monitor_poll(request, db)
    second = main.agent_link_monitor_poll(request, db)
    assert [item.id for item in first.monitors] == list(range(12, 2, -1))
    assert [item.id for item in second.monitors] == [2, 1]


def test_summary_and_chart_use_one_ordered_sample_set(db, monkeypatch):
    """时间相同的样本按 ID 排序，窗口裁剪与摘要使用同一次查询。"""

    monitor = models.LinkMonitor(node_id=1, name="m", target_host="10.0.0.2")
    db.add(monitor)
    db.flush()
    now = utc_now()
    for latency in (100, 10, 20, 40):
        db.add(models.LinkMonitorSample(monitor_id=monitor.id, checked_at=now, success=True, latency_ms=latency))
    db.commit()
    monkeypatch.setattr("link42_api.routes.monitors.LINK_MONITOR_SAMPLE_LIMIT", 3)
    with count_selects(db) as queries:
        detail = main.get_link_monitor_samples(1, "1h", db)
    assert len(queries) == 1
    assert "FROM link_monitors" in queries[0] and "JOIN link_monitor_samples" in queries[0]
    assert [sample.latency_ms for sample in detail.samples] == [10, 20, 40]
    assert detail.summary == detail.monitor.summary
    assert detail.summary.last_latency_ms == 40
    assert detail.summary.sample_count == 3
    assert detail.summary.jitter_ms == 15


def test_loss_uses_success_flag_even_if_latency_is_unavailable(db):
    """没有延迟读数的成功样本不计作丢包，也不伪造为零延迟。"""

    monitor = models.LinkMonitor(node_id=1, name="m", target_host="10.0.0.2")
    db.add(monitor)
    db.flush()
    for index, (success, latency) in enumerate([(True, 12.0), (False, None), (True, None)]):
        db.add(models.LinkMonitorSample(
            monitor_id=monitor.id, checked_at=utc_now() - timedelta(seconds=3-index),
            success=success, latency_ms=latency,
        ))
    db.commit()
    summary = main.summarize_monitor(db, monitor)
    assert summary.packet_loss == pytest.approx(1 / 3)
    assert summary.avg_latency_ms == 12
    assert summary.enabled is True
    assert summary.last_success is True
    assert summary.last_latency_ms is None


def test_late_samples_do_not_outlive_retention_or_move_last_check_back(db):
    """晚到的过期数据不能在清理之后才被 autoflush 写入。"""

    now = utc_now()
    db.add(models.LinkMonitor(
        node_id=1, name="test", target_host="10.0.0.1", retention_days=1, last_checked_at=now,
    ))
    db.commit()
    main.agent_link_monitor_result(schemas.AgentLinkMonitorResultRequest(
        node_id=1, token="token",
        results=[schemas.AgentLinkMonitorResultItem(monitor_id=1, checked_at=now-timedelta(days=2), success=False)],
    ), db)
    assert db.scalar(select(func.count(models.LinkMonitorSample.id))) == 0
    assert db.get(models.LinkMonitor, 1).last_checked_at == now


def add_monitored_links(db, count):
    """创建每端均有监测样本的双端 WireGuard 和 GRE 连接。"""

    for index in range(count):
        connection = models.Connection(name=f"g{index}", protocol_type="gre")
        pair = []
        for node_id, role in [(1, "local"), (2, "peer")]:
            interface = models.WireGuardInterface(node_id=node_id, name=f"w{index}", source="managed-node")
            pair.append(interface)
            endpoint = models.ConnectionEndpoint(
                connection=connection, node_id=node_id, interface_name=f"g{index}", role=role,
            )
            for target, latency in [(interface, node_id), (endpoint, 10 + node_id)]:
                monitor = models.LinkMonitor(node_id=node_id, name="m", target_host="10.0.0.1")
                target.link_monitors.append(monitor)
                monitor.samples.append(models.LinkMonitorSample(checked_at=utc_now(), success=True, latency_ms=latency))
                db.add(target)
        db.flush()
        for item, other in (pair, reversed(pair)):
            db.add(models.WireGuardPeer(
                interface_id=item.id, peer_node_id=other.node_id, peer_interface_id=other.id,
                public_key="peer", source="managed-node",
            ))
    db.commit()
    db.expunge_all()


def test_paused_monitor_keeps_history_and_latest_result_in_lists_and_details(db):
    """暂停保留旧样本，端点列表、拓扑和详情均携带启停状态及最近探测结果。"""

    add_monitored_links(db, 1)
    for monitor in db.scalars(select(models.LinkMonitor).where(models.LinkMonitor.node_id == 1)):
        monitor.enabled = False
        monitor.samples.append(models.LinkMonitorSample(
            checked_at=utc_now(), success=monitor.interface_id is not None, latency_ms=None,
        ))
    db.commit()
    connections = {link.protocol_type: link for link in main.list_node_connections(1, db)}
    for edge in main.build_topology(db).edges:
        summary = edge.local_monitor
        assert summary.enabled is False
        assert summary.last_success is (edge.protocol_type == "wireguard")
        assert summary.last_latency_ms is None
        assert summary.sample_count == 2
        assert edge.peer_monitor.enabled is True
        assert summary == connections[edge.protocol_type].endpoints[0].monitor_summary
        detail = main.get_link_monitor_samples(summary.monitor_id, "1h", db)
        assert summary == detail.summary == detail.monitor.summary
        assert detail.samples[-1].success is summary.last_success


def test_topology_and_connection_lists_batch_monitor_queries(db, record_property):
    """SQL 次数以批次为单位增长，同时保证不同协议的同号端点互不串用。"""

    add_monitored_links(db, 12)
    with count_selects(db) as topology_queries:
        topology = main.build_topology(db)
    assert len(topology.edges) == 24
    for edge in topology.edges:
        offset = 10 if edge.protocol_type == "gre" else 0
        assert edge.local_monitor.last_latency_ms == offset + 1
        assert edge.peer_monitor.last_latency_ms == offset + 2
    with count_selects(db) as list_queries:
        connections = main.list_node_connections(1, db)
    assert len(connections) == 24
    for connection in connections:
        offset = 10 if connection.protocol_type == "gre" else 0
        assert [item.monitor_summary.last_latency_ms for item in connection.endpoints] == [offset + 1, offset + 2]
    with count_selects(db) as config_queries:
        configs = main.list_interfaces(1, db)
    assert len(configs) == 12
    assert all(item.monitor_summary.last_latency_ms == 1 for item in configs)
    counts = (len(topology_queries), len(list_queries), len(config_queries))
    record_property("select_counts_topology_connections_configs", counts)
    assert counts[0] <= 9 and counts[1] <= 14 and counts[2] <= 6, counts


def test_replayed_batch_checks_existing_timestamps_in_bulk(db):
    """一个批次只查询一次重复时间点并拒绝其他节点的数据。"""

    now = utc_now()
    db.add_all([models.LinkMonitor(node_id=1, name=str(i), target_host="10.0.0.1") for i in range(10)])
    db.add(models.LinkMonitor(node_id=2, name="other", target_host="10.0.0.2"))
    db.commit()
    payload = schemas.AgentLinkMonitorResultRequest(node_id=1, token="token", results=[
        schemas.AgentLinkMonitorResultItem(monitor_id=i, checked_at=now, success=True, latency_ms=i)
        for i in range(1, 12)
    ])
    main.agent_link_monitor_result(payload, db)
    with count_selects(db) as queries:
        main.agent_link_monitor_result(payload, db)
    assert db.scalar(select(func.count(models.LinkMonitorSample.id))) == 10
    assert len(queries) <= 4


def test_monitor_migration_handles_initial_schema_and_creates_range_index(db, monkeypatch):
    """最早的 WireGuard 监测表无 GRE 端点列，重复启动也能升级。"""

    from link42_api import database

    engine = db.get_bind()
    monkeypatch.setattr(database, "engine", engine)
    db.execute(text("DROP TABLE link_monitors"))
    db.execute(text("CREATE TABLE link_monitors (id INTEGER PRIMARY KEY, node_id INTEGER, interface_id INTEGER)"))
    db.execute(text("INSERT INTO link_monitors (id, node_id, interface_id) VALUES (42, 1, NULL)"))
    db.commit()
    database.init_db()
    database.init_db()
    assert db.get(models.LinkMonitor, 42).connection_endpoint_id is None
    indexes = {row[1] for row in db.execute(text("PRAGMA index_list(link_monitor_samples)"))}
    assert "ix_link_monitor_samples_monitor_checked" in indexes
