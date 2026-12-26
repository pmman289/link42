"""WireGuard 接口和 GRE 端点监测目标及历史。"""

from __future__ import annotations

from datetime import timedelta
from itertools import chain

from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy import and_, select
from sqlalchemy.orm import Session

from .. import models, monitoring, schemas
from ..database import ensure_sqlite_transaction, get_db
from ..monitoring import (
    LINK_MONITOR_SAMPLE_LIMIT,
    configure_monitor,
    connection_endpoint_monitor,
    delete_link_monitors_where,
    interface_monitor,
    monitor_read,
    monitor_read_basic,
    parse_monitor_window,
    summarize_samples,
)
from ..node_runtime import require_online_node
from ..revisions import HttpResponse, RevisionHeader, check_revision, resource_revision, set_revision
from ..schemas.validation import PathId
from ..wireguard_configs import get_wireguard_config_or_404
from ..write_conflicts import flush_unique_or_conflict

router = APIRouter(tags=["链路监测"])


MonitorOwner = models.WireGuardInterface | models.ConnectionEndpoint


def _monitor_revision(monitor: models.LinkMonitor) -> str:
    """拆分实例与配置摘要，允许界面合并同一实例上互不冲突的字段修改。"""

    identity = resource_revision(
        "monitor", monitor.node_id, monitor.interface_id, monitor.connection_endpoint_id,
        monitor.id, monitor.created_at, monitor.target_changed_at, monitor.target_host,
    )
    # 调度、探测和统计的变化不应使配置表单过期。
    settings = resource_revision(
        identity, monitor.name, monitor.interval_seconds, monitor.retention_days, monitor.enabled,
    )
    return f"{monitor.node_id}.{identity}.{settings}"


def _bound_revision(owner: MonitorOwner, monitor: models.LinkMonitor | None) -> str:
    if monitor is not None:
        return _monitor_revision(monitor)
    # 空监测也有版本，防止旧表单在 SQLite 重用端点编号后误建到别的配置上。
    extras = owner.extras if isinstance(owner.extras, dict) else {}
    instance = extras.get("config_instance") or extras.get("ipam_incarnation")
    identity = resource_revision(
        "empty-monitor", owner.__tablename__, owner.id, owner.node_id, owner.created_at, instance,
    )
    return f"{owner.node_id}.{identity}.empty"


def _save_monitor(
    db: Session, monitor: models.LinkMonitor, response: Response | None, conflict: str,
) -> schemas.LinkMonitorRead:
    """在写事务内固定本次保存的结果和版本，避免提交后重新读取别人的修改。"""

    flush_unique_or_conflict(db, conflict)
    result = monitor_read_basic(monitor)
    if response is not None:
        set_revision(response, _monitor_revision(monitor))
    db.commit()
    return result


@router.get("/api/wireguard/configs/{interface_id}/link-monitor", response_model=schemas.LinkMonitorRead | None)
def get_interface_link_monitor(
    interface_id: PathId, db: Session = Depends(get_db), response: HttpResponse = None,
) -> schemas.LinkMonitorRead | None:
    """读取配置绑定的链路监测目标。"""

    ensure_sqlite_transaction(db)
    interface = get_wireguard_config_or_404(interface_id, db)
    monitor = interface_monitor(db, interface_id)
    if response is not None:
        set_revision(response, _bound_revision(interface, monitor))
    return monitor_read(db, monitor) if monitor else None


@router.post("/api/wireguard/configs/{interface_id}/link-monitor", response_model=schemas.LinkMonitorRead)
def upsert_interface_link_monitor(
    interface_id: PathId,
    payload: schemas.LinkMonitorCreate,
    db: Session = Depends(get_db),
    revision: RevisionHeader = None,
    response: HttpResponse = None,
) -> schemas.LinkMonitorRead:
    """创建或覆盖配置的链路监测目标。"""

    interface = get_wireguard_config_or_404(interface_id, db, writing=True)
    current = interface_monitor(db, interface_id, writing=True)
    check_revision(revision, _bound_revision(interface, current))
    require_online_node(db, interface.node_id)
    monitor = configure_monitor(
        db, current, payload, node_id=interface.node_id,
        default_name=f"{interface.name} latency", interface_id=interface.id,
    )
    return _save_monitor(db, monitor, response, "link monitor already exists for this interface")


@router.get("/api/connection-endpoints/{endpoint_id}/link-monitor", response_model=schemas.LinkMonitorRead | None)
def get_connection_endpoint_link_monitor(
    endpoint_id: PathId, db: Session = Depends(get_db), response: HttpResponse = None,
) -> schemas.LinkMonitorRead | None:
    """读取通用连接端点绑定的链路监测目标。"""

    ensure_sqlite_transaction(db)
    endpoint = db.get(models.ConnectionEndpoint, endpoint_id, populate_existing=True)
    if endpoint is None:
        raise HTTPException(status_code=404, detail="connection endpoint not found")
    monitor = connection_endpoint_monitor(db, endpoint_id)
    if response is not None:
        set_revision(response, _bound_revision(endpoint, monitor))
    return monitor_read(db, monitor) if monitor else None


@router.post("/api/connection-endpoints/{endpoint_id}/link-monitor", response_model=schemas.LinkMonitorRead)
def upsert_connection_endpoint_link_monitor(
    endpoint_id: PathId,
    payload: schemas.LinkMonitorCreate,
    db: Session = Depends(get_db),
    revision: RevisionHeader = None,
    response: HttpResponse = None,
) -> schemas.LinkMonitorRead:
    """创建或覆盖通用连接端点的链路监测目标。"""

    ensure_sqlite_transaction(db, immediate=True)
    endpoint = db.get(models.ConnectionEndpoint, endpoint_id, with_for_update=True, populate_existing=True)
    if endpoint is None:
        raise HTTPException(status_code=404, detail="connection endpoint not found")
    current = connection_endpoint_monitor(db, endpoint_id, writing=True)
    check_revision(revision, _bound_revision(endpoint, current))
    require_online_node(db, endpoint.node_id)
    monitor = configure_monitor(
        db, current, payload, node_id=endpoint.node_id,
        default_name=f"{endpoint.interface_name} latency", endpoint_id=endpoint.id,
    )
    return _save_monitor(db, monitor, response, "link monitor already exists for this endpoint")


@router.patch("/api/link-monitors/{monitor_id}", response_model=schemas.LinkMonitorRead)
def update_link_monitor(
    monitor_id: PathId,
    payload: schemas.LinkMonitorUpdate,
    db: Session = Depends(get_db),
    revision: RevisionHeader = None,
    response: HttpResponse = None,
) -> schemas.LinkMonitorRead:
    """修改链路监测目标。"""

    ensure_sqlite_transaction(db, immediate=True)
    monitor = db.get(models.LinkMonitor, monitor_id, with_for_update=True, populate_existing=True)
    if monitor is None:
        raise HTTPException(status_code=404, detail="link monitor not found")
    check_revision(revision, _monitor_revision(monitor))
    require_online_node(db, monitor.node_id)
    current = schemas.LinkMonitorCreate.model_validate(monitor, from_attributes=True)
    changes = payload.model_dump(exclude_unset=True)
    configured = current.model_copy(update=changes)
    configure_monitor(db, monitor, configured, node_id=monitor.node_id, default_name=monitor.name)
    return _save_monitor(db, monitor, response, "link monitor already exists")


@router.delete("/api/link-monitors/{monitor_id}")
def delete_link_monitor(
    monitor_id: PathId, db: Session = Depends(get_db), revision: RevisionHeader = None,
) -> dict[str, str]:
    """删除链路监测目标及历史样本。"""

    ensure_sqlite_transaction(db, immediate=True)
    monitor = db.get(models.LinkMonitor, monitor_id, with_for_update=True, populate_existing=True)
    if monitor is None:
        raise HTTPException(status_code=404, detail="link monitor not found")
    check_revision(revision, _monitor_revision(monitor))
    delete_link_monitors_where(db, models.LinkMonitor.id == monitor_id)
    db.commit()
    return {"status": "deleted"}


@router.get("/api/link-monitors/{monitor_id}/samples", response_model=schemas.LinkMonitorSamplesResponse)
def get_link_monitor_samples(
    monitor_id: PathId,
    window: str | None = "1h",
    db: Session = Depends(get_db),
    revision: RevisionHeader = None,
    response: HttpResponse = None,
) -> schemas.LinkMonitorSamplesResponse:
    """读取链路监测历史样本，用于前端绘图。"""

    # 同一条查询获取目标和样本，防止并发改址时读取新目标的样本和旧目标的版本。
    owner, sample = models.LinkMonitor, models.LinkMonitorSample
    now = monitoring.utc_now()
    requested = parse_monitor_window(window)
    query = (
        select(owner, sample)
        .outerjoin(sample, and_(
            sample.monitor_id == owner.id, sample.checked_at.between(now - requested, now),
            monitoring._current_target_sample(),
        ))
        .where(owner.id == monitor_id)
        .order_by(sample.checked_at.desc(), sample.id.desc())
        .limit(LINK_MONITOR_SAMPLE_LIMIT)
        .execution_options(populate_existing=True, yield_per=256)
    )
    samples: list[models.LinkMonitorSample] = []
    with db.execute(query) as rows:
        first = next(rows, None)
        if first is None:
            raise HTTPException(status_code=404, detail="link monitor not found")
        monitor = first[0]
        current = _monitor_revision(monitor)
        check_revision(revision, current)
        if response is not None:
            set_revision(response, current)
        since = now - min(requested, timedelta(days=monitor.retention_days))
        for _, point in chain((first,), rows):
            if point is None or point.checked_at < since:
                break
            samples.append(point)
    samples.reverse()
    summary = summarize_samples(monitor, samples)
    monitor_data = schemas.LinkMonitorRead.model_validate(monitor)
    monitor_data.summary = summary
    return schemas.LinkMonitorSamplesResponse(
        monitor=monitor_data,
        summary=summary,
        samples=[schemas.LinkMonitorSampleRead.model_validate(sample) for sample in samples],
    )
