"""链路监测的调度、样本读写和按端点批量统计。"""

from __future__ import annotations

import logging
from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from itertools import groupby, pairwise
from operator import itemgetter
from typing import Any, Protocol

from fastapi import HTTPException
from link42_common.agent_protocol import AGENT_MONITOR_BATCH_LIMIT
from link42_common.time import utc_now
from sqlalchemy import ColumnElement, delete, or_, select, tuple_, update
from sqlalchemy.orm import Session

from . import models, schemas
from .database import ensure_sqlite_transaction
from .database_results import affected_rows

logger = logging.getLogger("link42.api.monitoring")
# 拓扑和配置列表展示最近一小时的统计。
MONITOR_SUMMARY_WINDOW = timedelta(hours=1)
# 每条链路独立限制读取的历史记录数量。
LINK_MONITOR_SAMPLE_LIMIT = 20_000
# 限制一批 IN 查询的参数数量，兼容旧版 SQLite。
_MONITOR_BATCH_SIZE = 400


def parse_monitor_window(value: str | None) -> timedelta:
    """解析前端图表窗口参数。"""

    mapping = {
        "1h": timedelta(hours=1),
        "6h": timedelta(hours=6),
        "1d": timedelta(days=1),
        "7d": timedelta(days=7),
        "30d": timedelta(days=30),
    }
    key = value or "1h"
    if key not in mapping:
        raise HTTPException(status_code=422, detail="invalid monitor window")
    return mapping[key]


def delete_link_monitors_where(db: Session, *criteria: Any) -> tuple[int, int]:
    """按条件集合删除链路监测及历史样本，避免 ORM 逐条加载大量样本。"""

    if not criteria:
        raise ValueError("link monitor deletion criteria must not be empty")
    monitor_ids = select(models.LinkMonitor.id).where(*criteria)
    sample_result = db.execute(
        delete(models.LinkMonitorSample).where(models.LinkMonitorSample.monitor_id.in_(monitor_ids)),
        execution_options={"synchronize_session": False},
    )
    monitor_result = db.execute(
        delete(models.LinkMonitor).where(*criteria),
        execution_options={"synchronize_session": False},
    )
    sample_count = max(affected_rows(sample_result), 0)
    monitor_count = max(affected_rows(monitor_result), 0)
    if monitor_count or sample_count:
        logger.info("批量删除链路监测 monitor_count=%d sample_count=%d", monitor_count, sample_count)
    return monitor_count, sample_count


def monitor_status(latency_ms: float | None, packet_loss: float, stability_score: int, sample_count: int) -> str:
    """把监测指标归类为前端颜色状态。"""

    if sample_count == 0:
        return "unknown"
    if packet_loss > 0.05 or stability_score < 70 or (latency_ms is not None and latency_ms > 180):
        return "critical"
    if packet_loss > 0.01 or stability_score < 90 or (latency_ms is not None and latency_ms > 80):
        return "warning"
    return "healthy"


class SampleMetrics(Protocol):
    """单条样本和批量统计查询仅共享这些必要字段。"""

    checked_at: datetime
    success: bool
    latency_ms: float | None


def summarize_samples(
    monitor: models.LinkMonitor, samples: Sequence[SampleMetrics],
) -> schemas.LinkMonitorSummary:
    """在已按时间和 ID 正序排列的同一组样本上计算丢包、延迟和抖动。"""

    return _summarize_metrics(monitor, ((item.checked_at, item.success, item.latency_ms) for item in samples))


def _summarize_metrics(
    monitor: models.LinkMonitor, metrics: Iterable[tuple[datetime, bool, float | None]],
) -> schemas.LinkMonitorSummary:
    """单遍处理结果。探测成功但未记录时延时，仍计入成功数。"""

    latencies: list[float] = []
    sample_count = lost = 0
    last_checked = monitor.last_checked_at
    last_success = None
    last_latency = None
    for last_checked, last_success, latency in metrics:
        sample_count += 1
        lost += not last_success
        last_latency = float(latency) if last_success and latency is not None else None
        if last_latency is not None:
            latencies.append(last_latency)
    if not sample_count:
        return schemas.LinkMonitorSummary(
            monitor_id=monitor.id,
            target_host=monitor.target_host,
            enabled=monitor.enabled,
            packet_loss=0,
            stability_score=0,
            status="unknown",
            sample_count=0,
            last_checked_at=monitor.last_checked_at,
        )
    packet_loss = lost / sample_count
    avg_latency = sum(latencies) / len(latencies) if latencies else None
    min_latency = min(latencies) if latencies else None
    max_latency = max(latencies) if latencies else None
    jitter = (
        sum(abs(current - previous) for previous, current in pairwise(latencies)) / (len(latencies) - 1)
        if len(latencies) > 1
        else 0.0 if latencies else None
    )
    latency_penalty = min((avg_latency or 0) / 20, 20)
    jitter_penalty = min((jitter or 0) / 5, 20)
    stability = max(0, min(100, round(100 - packet_loss * 100 - latency_penalty - jitter_penalty)))
    return schemas.LinkMonitorSummary(
        monitor_id=monitor.id,
        target_host=monitor.target_host,
        enabled=monitor.enabled,
        last_success=last_success,
        last_latency_ms=last_latency,
        avg_latency_ms=avg_latency,
        min_latency_ms=min_latency,
        max_latency_ms=max_latency,
        jitter_ms=jitter,
        packet_loss=packet_loss,
        stability_score=stability,
        status=monitor_status(last_latency, packet_loss, stability, sample_count),
        sample_count=sample_count,
        last_checked_at=last_checked,
    )


def _current_target_sample() -> ColumnElement[bool]:
    """先按监测目标变更时间过滤，再排序限量，保证详情与批量摘要使用同一口径。"""

    changed = models.LinkMonitor.target_changed_at
    return or_(changed.is_(None), models.LinkMonitorSample.checked_at >= changed)


def recent_samples(
    db: Session,
    monitor_id: int,
    window: timedelta,
    limit: int = LINK_MONITOR_SAMPLE_LIMIT,
) -> list[models.LinkMonitorSample]:
    """只读取当前窗口的最新一批样本，同一时间的结果按入库顺序展示。"""

    sample = models.LinkMonitorSample
    now = utc_now()
    rows = list(db.scalars(
        select(sample)
        .join(models.LinkMonitor, models.LinkMonitor.id == sample.monitor_id)
        .where(sample.monitor_id == monitor_id, sample.checked_at.between(now - window, now), _current_target_sample())
        .order_by(sample.checked_at.desc(), sample.id.desc())
        .limit(limit)
    ))
    rows.reverse()
    return rows


def summarize_monitor(
    db: Session, monitor: models.LinkMonitor, window: timedelta = MONITOR_SUMMARY_WINDOW,
) -> schemas.LinkMonitorSummary:
    """读取一个监测目标的近期摘要。"""

    window = min(window, timedelta(days=monitor.retention_days))
    return summarize_samples(monitor, recent_samples(db, monitor.id, window))


@dataclass
class MonitorSummaries:
    """按两张业务表分别索引摘要，避免相同数字 ID 串用监测数据。"""

    interfaces: dict[int, schemas.LinkMonitorSummary] = field(default_factory=dict)
    endpoints: dict[int, schemas.LinkMonitorSummary] = field(default_factory=dict)


def _summarize_batch(
    db: Session, monitors: dict[int, models.LinkMonitor], now: datetime, limit: int,
) -> dict[int, schemas.LinkMonitorSummary]:
    """一次查询取每个目标的最新样本，逐个目标计算，不在内存中构造样本对象。"""

    monitor, sample = models.LinkMonitor, models.LinkMonitorSample
    # 先沿 (monitor_id, checked_at, rowid) 索引倒序取有限的 ID。高频目标也只读取
    # 上限以内的记录，省去对整个时间窗排名。外层恢复详情页使用的正序。
    latest_ids = (
        select(sample.id)
        .where(
            sample.monitor_id == monitor.id,
            sample.checked_at.between(now - MONITOR_SUMMARY_WINDOW, now),
            _current_target_sample(),
        )
        .order_by(sample.checked_at.desc(), sample.id.desc())
        .limit(max(0, limit))
        .correlate(monitor)
    )
    query = (
        select(monitor.id, sample.checked_at, sample.success, sample.latency_ms)
        .select_from(monitor)
        .join(sample, sample.id.in_(latest_ids))
        .where(monitor.id.in_(monitors))
        .order_by(monitor.id, sample.checked_at, sample.id)
        .execution_options(yield_per=1000)
    )
    with db.connection().execute(query) as results:
        return {
            monitor_id: _summarize_metrics(
                monitors[monitor_id], ((checked, success, latency) for _, checked, success, latency in rows),
            )
            for monitor_id, rows in groupby(results, key=itemgetter(0))
        }


def load_monitor_summaries(
    db: Session,
    *,
    interface_ids: Sequence[int] = (),
    endpoint_ids: Sequence[int] = (),
    limit: int = LINK_MONITOR_SAMPLE_LIMIT,
) -> MonitorSummaries:
    """在拓扑或连接列表序列化前按批加载，避免逐端点查询监测和样本。"""

    result = MonitorSummaries()
    now = utc_now()
    for offset in range(0, max(len(interface_ids), len(endpoint_ids)), _MONITOR_BATCH_SIZE):
        batch = slice(offset, offset + _MONITOR_BATCH_SIZE)
        monitor = models.LinkMonitor
        bindings = []
        if interface_ids[batch]:
            bindings.append(monitor.interface_id.in_(interface_ids[batch]))
        if endpoint_ids[batch]:
            bindings.append(monitor.connection_endpoint_id.in_(endpoint_ids[batch]))
        monitors = {m.id: m for m in db.scalars(select(monitor).where(or_(*bindings)).order_by(monitor.id))}
        if not monitors:
            continue
        stats = _summarize_batch(db, monitors, now, limit)
        for item in monitors.values():
            summary = stats.get(item.id) or summarize_samples(item, [])
            if item.interface_id is not None:
                result.interfaces.setdefault(item.interface_id, summary)
            if item.connection_endpoint_id is not None:
                result.endpoints.setdefault(item.connection_endpoint_id, summary)
    return result


def interface_monitor(db: Session, interface_id: int, *, writing: bool = False) -> models.LinkMonitor | None:
    """读取配置绑定的第一个链路监测目标。"""

    query = (
        select(models.LinkMonitor)
        .where(models.LinkMonitor.interface_id == interface_id)
        .order_by(models.LinkMonitor.id)
        .limit(1)
        .execution_options(populate_existing=True)
    )
    return db.scalar(query.with_for_update() if writing else query)


def connection_endpoint_monitor(db: Session, endpoint_id: int, *, writing: bool = False) -> models.LinkMonitor | None:
    """读取通用连接端点绑定的第一个链路监测目标。"""

    query = (
        select(models.LinkMonitor)
        .where(models.LinkMonitor.connection_endpoint_id == endpoint_id)
        .order_by(models.LinkMonitor.id)
        .limit(1)
        .execution_options(populate_existing=True)
    )
    return db.scalar(query.with_for_update() if writing else query)


def monitor_read(db: Session, monitor: models.LinkMonitor, window: timedelta = MONITOR_SUMMARY_WINDOW) -> schemas.LinkMonitorRead:
    """把监测目标转成带摘要的响应。"""

    result = schemas.LinkMonitorRead.model_validate(monitor)
    result.summary = summarize_monitor(db, monitor, window)
    return result


def monitor_read_basic(monitor: models.LinkMonitor) -> schemas.LinkMonitorRead:
    """把监测目标转成基础响应，保存操作不在同步路径里计算历史摘要。"""

    return schemas.LinkMonitorRead.model_validate(monitor)


def configure_monitor(
    db: Session,
    monitor: models.LinkMonitor | None,
    payload: schemas.LinkMonitorCreate,
    *,
    node_id: int,
    default_name: str,
    interface_id: int | None = None,
    endpoint_id: int | None = None,
) -> models.LinkMonitor:
    """统一配置两种端点的探测参数，事务由调用的路由提交。"""

    now = utc_now()
    if monitor is None:
        # SQLite 会复用已删除的主键，且 CURRENT_TIMESTAMP 只有秒精度。
        # 即使同一地址在同一秒内重建，也要隔开前一实例的迟到样本。
        monitor = models.LinkMonitor(
            node_id=node_id, interface_id=interface_id, connection_endpoint_id=endpoint_id,
            created_at=now, target_changed_at=now,
        )
        db.add(monitor)
    elif monitor.target_host != payload.target_host:
        monitor.target_changed_at = now
        monitor.last_checked_at = None
    monitor.name = (payload.name or "").strip() or default_name
    monitor.target_host = payload.target_host
    monitor.interval_seconds = payload.interval_seconds
    monitor.retention_days = payload.retention_days
    monitor.enabled = payload.enabled
    monitor.next_due_at = now if payload.enabled else None
    return monitor


def claim_due_monitors(db: Session, node_id: int, now: datetime) -> list[schemas.AgentLinkMonitorRead]:
    """优先分配从未调度和最早到期的目标，避免低编号目标长期占完批次。"""

    monitor = models.LinkMonitor
    due = (
        monitor.node_id == node_id,
        monitor.enabled.is_(True),
        or_(monitor.next_due_at.is_(None), monitor.next_due_at <= now),
    )
    candidates = db.scalars(
        select(monitor).where(*due)
        .order_by(monitor.next_due_at.is_not(None), monitor.next_due_at, monitor.id)
        .limit(AGENT_MONITOR_BATCH_LIMIT)
    )
    claimed = []
    for item in candidates:
        updated = db.execute(
            update(monitor)
            .where(
                monitor.id == item.id, *due,
                monitor.target_host == item.target_host, monitor.interval_seconds == item.interval_seconds,
            )
            .values(next_due_at=now + timedelta(seconds=item.interval_seconds))
            .execution_options(synchronize_session="fetch")
        )
        if affected_rows(updated) == 1:
            claimed.append(schemas.AgentLinkMonitorRead(
                id=item.id, target_host=item.target_host,
                timeout_seconds=max(1.0, min(3.0, item.interval_seconds * 0.8)),
            ))
    return claimed


def _undated_sample_time(monitor: models.LinkMonitor, now: datetime, remaining: int) -> datetime | None:
    """无时间的旧报文只接受初始目标在当前下发窗口内的首批结果。"""

    checked_at = now - timedelta(microseconds=remaining)
    if monitor.target_changed_at is None:
        # 升级前的原始记录没有目标起点，保留历史协议行为。
        return checked_at
    if monitor.created_at != monitor.target_changed_at or monitor.next_due_at is None or monitor.next_due_at <= now:
        return None
    claimed_at = monitor.next_due_at - timedelta(seconds=monitor.interval_seconds)
    if not monitor.created_at <= claimed_at <= now:
        return None
    if monitor.last_checked_at is not None and monitor.last_checked_at >= claimed_at:
        return None
    # 粗粒度时钟可能令派发与上报时刻相等。此时由样本主键保持批内顺序。
    return max(checked_at, claimed_at)


def record_monitor_results(
    db: Session, node_id: int, results: list[schemas.AgentLinkMonitorResultItem], now: datetime,
) -> tuple[int, int]:
    """批量核对时间戳和归属，按保留期清理并更新最后观测时间。"""

    if not results:
        return 0, 0
    # 同一目标的并发重传须串行检查，历史上允许同时间多条样本，不能增加唯一约束。
    ensure_sqlite_transaction(db, immediate=True)
    monitor_ids = {item.monitor_id for item in results if 0 < item.monitor_id < 2**63}
    monitors = {m.id: m for m in db.scalars(
        select(models.LinkMonitor)
        .where(models.LinkMonitor.node_id == node_id, models.LinkMonitor.id.in_(monitor_ids))
        .order_by(models.LinkMonitor.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )}
    samples = []
    explicit_keys = set()
    cutoffs: dict[datetime, set[int]] = defaultdict(set)
    for index, item in enumerate(results):
        monitor = monitors.get(item.monitor_id)
        if monitor is None:
            logger.warning("忽略未知链路监测结果 node_id=%s monitor_id=%s", node_id, item.monitor_id)
            continue
        if not monitor.enabled or (item.target_host is not None and item.target_host != monitor.target_host):
            continue
        checked_at = item.checked_at
        if checked_at is None:
            # 换址后不能仅凭 ID 或 IP 判断它属于哪一轮，即使后来改回了同一个 IP。
            checked_at = _undated_sample_time(monitor, now, len(results) - index)
            if checked_at is None:
                continue
        cutoff = now - timedelta(days=monitor.retention_days)
        cutoffs[cutoff].add(monitor.id)
        checked_at = min(checked_at, now)
        if checked_at < cutoff or (monitor.target_changed_at is not None and checked_at < monitor.target_changed_at):
            continue
        key = (monitor.id, checked_at)
        if item.checked_at is not None:
            if key in explicit_keys:
                continue
            explicit_keys.add(key)
        samples.append((monitor, checked_at, item))

    sample = models.LinkMonitorSample
    duplicates = set()
    if explicit_keys:
        duplicates = set(db.execute(
            select(sample.monitor_id, sample.checked_at)
            .where(tuple_(sample.monitor_id, sample.checked_at).in_(explicit_keys))
        ))
    recorded = failed = 0
    for monitor, checked_at, item in samples:
        if item.checked_at is not None and (monitor.id, checked_at) in duplicates:
            continue
        db.add(sample(
            monitor_id=monitor.id, checked_at=checked_at, success=item.success,
            latency_ms=item.latency_ms if item.success else None, error=item.error,
        ))
        if monitor.last_checked_at is None or checked_at > monitor.last_checked_at:
            monitor.last_checked_at = checked_at
        recorded += 1
        if not item.success:
            failed += 1
    for cutoff, ids in cutoffs.items():
        db.execute(
            delete(sample).where(sample.monitor_id.in_(ids), sample.checked_at < cutoff),
            execution_options={"synchronize_session": False},
        )
    return recorded, failed
