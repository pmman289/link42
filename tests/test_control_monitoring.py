"""目标修改不能让旧链路的样本进入新链路的图表或批量统计。"""

from datetime import UTC, timedelta

import pytest
from control_fixtures import IDENTITY
from control_fixtures import db as db
from link42_api import models, schemas
from link42_api.monitoring import load_monitor_summaries, record_monitor_results
from link42_api.routes import agent, monitors
from link42_common.time import utc_now
from pydantic import ValidationError
from sqlalchemy import func, select

OLD = "192.0.2.2"
NEW = "fe80::1%wg-demo"


@pytest.fixture
def monitor(db, monkeypatch):
    interface = models.WireGuardInterface(node_id=1, name="wg-demo")
    db.add(interface)
    db.flush()
    now = utc_now() - timedelta(seconds=5)
    created = now - timedelta(seconds=5)
    with monkeypatch.context() as clock:
        clock.setattr("link42_api.monitoring.utc_now", lambda: created)
        monitors.upsert_interface_link_monitor(
            interface.id,
            schemas.LinkMonitorCreate(target_host=OLD, interval_seconds=24, retention_days=2, name="demo"),
            db,
        )
        item = db.scalar(select(models.LinkMonitor))
        assert item.created_at == item.target_changed_at == created
        clock.setattr(agent, "utc_now", lambda: created + timedelta(seconds=1))
        assert agent.agent_link_monitor_poll(schemas.AgentPollRequest(**IDENTITY), db).monitors
    assert record_monitor_results(
        db, 1, [schemas.AgentLinkMonitorResultItem(monitor_id=item.id, success=True, latency_ms=100)], now,
    ) == (1, 0)
    db.commit()
    return item


@pytest.mark.parametrize("using_patch", [False, True])
def test_chart_and_topology_exclude_history_from_a_previous_target(db, monitor, using_patch):
    assert monitors.get_link_monitor_samples(monitor.id, "1h", db).summary.sample_count == 1
    if using_patch:
        monitors.update_link_monitor(monitor.id, schemas.LinkMonitorUpdate(target_host=NEW), db)
    else:
        monitors.upsert_interface_link_monitor(monitor.interface_id, schemas.LinkMonitorCreate(target_host=NEW), db)
    assert monitor.target_changed_at is not None
    assert monitor.last_checked_at is None
    assert not monitors.get_link_monitor_samples(monitor.id, "1h", db).samples
    assert load_monitor_summaries(db, interface_ids=[monitor.interface_id]).interfaces[monitor.interface_id].sample_count == 0
    poll = agent.agent_link_monitor_poll(schemas.AgentPollRequest(**IDENTITY), db)
    assert [(m.id, m.target_host) for m in poll.monitors] == [(monitor.id, NEW)]
    before = (monitor.target_changed_at - timedelta(microseconds=1)).replace(tzinfo=UTC)
    now = utc_now()
    result = schemas.AgentLinkMonitorResultItem
    items = [
        result(monitor_id=monitor.id, success=False, target_host=OLD, checked_at=now),
        result(monitor_id=monitor.id, success=False, checked_at=before),
        result(monitor_id=monitor.id, success=False),
        result(monitor_id=monitor.id, success=True, latency_ms=20, target_host=NEW, checked_at=now),
    ]
    assert record_monitor_results(db, 1, items, now) == (1, 0)
    db.commit()
    # 旧 Agent 不携带目标字段，仍可凭修改后的采样时间入库。
    current = result(monitor_id=monitor.id, success=True, latency_ms=40, checked_at=utc_now())
    assert record_monitor_results(db, 1, [current], utc_now()) == (1, 0)
    db.commit()
    chart = monitors.get_link_monitor_samples(monitor.id, "1h", db)
    topology = load_monitor_summaries(db, interface_ids=[monitor.interface_id])
    assert chart.summary == topology.interfaces[monitor.interface_id]
    assert chart.summary.avg_latency_ms == 30
    assert [item.latency_ms for item in chart.samples] == [20, 40]
    assert db.scalar(select(func.count(models.LinkMonitorSample.id))) == 3


def test_patch_preserves_other_settings_and_ignores_in_flight_results_after_disable(db, monitor):
    created = monitor.target_changed_at
    saved = monitors.update_link_monitor(monitor.id, schemas.LinkMonitorUpdate(enabled=False), db)
    assert not saved.enabled and monitor.next_due_at is None
    assert monitor.target_changed_at == created
    assert (saved.name, saved.interval_seconds, saved.retention_days, saved.target_host) == ("demo", 24, 2, OLD)
    assert record_monitor_results(
        db, 1, [schemas.AgentLinkMonitorResultItem(monitor_id=monitor.id, success=False)], utc_now(),
    ) == (0, 0)
    assert monitors.get_link_monitor_samples(monitor.id, "1h", db).summary.sample_count == 1


@pytest.mark.parametrize("host", ["fe80::1%..", "fe80::1%-foo", "fe80::1%wg test", "fe80::1%a/b", "example.org"])
def test_invalid_monitor_host_rejected_in_both_directions(host):
    with pytest.raises(ValidationError):
        schemas.LinkMonitorCreate(target_host=host)
    with pytest.raises(ValidationError):
        schemas.AgentLinkMonitorResultItem(monitor_id=1, target_host=host, success=False)


@pytest.mark.parametrize("key", ["enabled", "target_host", "interval_seconds", "retention_days"])
def test_monitor_patch_disallows_explicit_nulls(key):
    with pytest.raises(ValidationError):
        schemas.LinkMonitorUpdate.model_validate({key: None})


@pytest.mark.parametrize("limit", [0, 1, 2, 3, 4, 5])
def test_batch_uses_latest_ids_and_tracks_loss_independently_of_latency(db, monitor, limit):
    from link42_api.monitoring import recent_samples, summarize_samples

    moment = utc_now() - timedelta(seconds=1)
    for success, latency in [(True, 15), (False, 999), (True, 20), (True, 0), (True, None)]:
        db.add(models.LinkMonitorSample(
            monitor_id=monitor.id, checked_at=moment, success=success, latency_ms=latency,
        ))
    db.commit()
    batch = load_monitor_summaries(db, interface_ids=[monitor.interface_id], limit=limit)
    summary = batch.interfaces[monitor.interface_id]
    assert summary == summarize_samples(monitor, recent_samples(db, monitor.id, timedelta(hours=1), limit))
    assert summary.sample_count == limit
    assert summary.last_latency_ms is None
    if limit == 5:
        assert summary.packet_loss == 0.2
        assert summary.jitter_ms == 12.5
        assert summary.avg_latency_ms == pytest.approx(35 / 3)
        assert (summary.min_latency_ms, summary.max_latency_ms) == (0, 20)
        assert summary.last_checked_at == moment
