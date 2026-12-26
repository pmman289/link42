"""验证大批量监测摘要的时间边界、每目标上限及 Python 分配峰值。"""

from datetime import datetime, timedelta
import json
import tracemalloc

from benchmark_workflows import _measure, controller as controller


NOW = datetime(2026, 1, 2, 12, 0, 0)
IDS = range(1, 401)
CHANGED = NOW - timedelta(minutes=1)


def _populate(db, models):
    from network_records import sample_nodes

    sample_nodes(db, 1)
    db.execute(models.WireGuardInterface.__table__.insert(), [
        {"id": i, "node_id": 1, "name": f"wg{i}"} for i in IDS
    ])
    db.execute(models.Connection.__table__.insert(), [
        {"id": i, "name": f"gre{i}", "protocol_type": "gre"} for i in IDS
    ])
    db.execute(models.ConnectionEndpoint.__table__.insert(), [
        {"id": i, "node_id": 1, "connection_id": i, "interface_name": f"gre{i}", "role": "local"}
        for i in IDS
    ])
    db.execute(models.LinkMonitor.__table__.insert(), [
        {
            "id": i + offset, "node_id": 1, "name": f"monitor-{i + offset}",
            "target_host": f"2001:db8::{i + offset:x}", "interface_id": i if offset == 0 else None,
            "connection_endpoint_id": i if offset else None,
            "target_changed_at": CHANGED if i + offset == 401 else None,
        }
        for offset in (0, 400) for i in IDS
    ])

    def point(monitor_id, checked_at, latency, success=True):
        return {"monitor_id": monitor_id, "checked_at": checked_at, "latency_ms": latency, "success": success}

    # 一半目标无样本。首个 GRE 目标只有切换当时和之后的当前目标样本可见。
    samples = [point(i, NOW, i) for i in range(1, 800, 2) if i != 401]
    samples.extend([
        point(1, NOW - timedelta(hours=1, microseconds=1), 3000),
        point(1, NOW - timedelta(hours=1), 25),
        point(401, CHANGED - timedelta(microseconds=1), 2000),
        point(401, CHANGED, 10), point(401, NOW, None, False),
        point(401, NOW, None), point(401, NOW, 20),
        point(401, NOW + timedelta(microseconds=1), 1000),
    ])
    # 同一时间按 ID 裁剪，刻意制造单条链路比 20,000 点上限多一个样本。
    for i in range(20_001):
        checked = NOW - timedelta(milliseconds=((20_000 - i) // 2) * 100)
        samples.append(point(400, checked, (i % 173) / 4 if i % 13 and i % 9 else None, i % 9 != 0))
    db.execute(models.LinkMonitorSample.__table__.insert(), samples)


def test_monitor_batch_boundaries(controller, monkeypatch):
    from link42_api import models, monitoring

    main, database, _ = controller
    monkeypatch.setattr(monitoring, "utc_now", lambda: NOW)
    with database.SessionLocal.begin() as db:
        _populate(db, models)

    def read(limit=20_000):
        with database.SessionLocal() as db:
            return monitoring.load_monitor_summaries(db, interface_ids=IDS, endpoint_ids=IDS, limit=limit)

    for limit in (3, 20_000):
        summaries = read(limit)
        assert len(summaries.interfaces) == len(summaries.endpoints) == 400
        assert summaries.interfaces[400].sample_count == limit
        assert summaries.interfaces[1].sample_count == 2
        assert summaries.endpoints[1].sample_count == min(limit, 4)
        assert summaries.endpoints[1].last_latency_ms == 20
        assert summaries.endpoints[400].status == "unknown"
        with database.SessionLocal() as db:
            for offset, items in ((0, summaries.interfaces), (400, summaries.endpoints)):
                assert all(items[i].monitor_id == i + offset for i in IDS)
                for i in (1, 2, 3, 199, 200, 201, 399, 400):
                    target = db.get(models.LinkMonitor, i + offset)
                    rows = monitoring.recent_samples(db, target.id, timedelta(hours=1), limit)
                    assert items[i] == monitoring.summarize_samples(target, rows)

    result = _measure(read, engine=database.engine)
    assert result["sql"] <= 10
    if not tracemalloc.is_tracing():
        tracemalloc.start()
        try:
            read()
            result["peak_python_bytes"] = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
    assert database.engine.pool.checkedout() == 0
    print("BATCH " + json.dumps({"source": main.__file__, "monitors": 800, **result}))
