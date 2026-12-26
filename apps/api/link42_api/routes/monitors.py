"""WireGuard 接口和 GRE 端点监测目标及历史。"""

from __future__ import annotations

from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from .. import models, schemas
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
    recent_samples,
    summarize_samples,
)
from ..node_runtime import require_online_node
from ..schemas.validation import PathId
from ..wireguard_configs import get_wireguard_config_or_404
from ..write_conflicts import commit_unique_or_conflict

router = APIRouter(tags=["链路监测"])


@router.get("/api/wireguard/configs/{interface_id}/link-monitor", response_model=schemas.LinkMonitorRead | None)
def get_interface_link_monitor(interface_id: PathId, db: Session = Depends(get_db)) -> schemas.LinkMonitorRead | None:
    """读取配置绑定的链路监测目标。"""

    get_wireguard_config_or_404(interface_id, db)
    monitor = interface_monitor(db, interface_id)
    return monitor_read(db, monitor) if monitor else None


@router.post("/api/wireguard/configs/{interface_id}/link-monitor", response_model=schemas.LinkMonitorRead)
def upsert_interface_link_monitor(
    interface_id: PathId,
    payload: schemas.LinkMonitorCreate,
    db: Session = Depends(get_db),
) -> schemas.LinkMonitorRead:
    """创建或覆盖配置的链路监测目标。"""

    interface = get_wireguard_config_or_404(interface_id, db, writing=True)
    require_online_node(db, interface.node_id)
    monitor = configure_monitor(
        db, interface_monitor(db, interface_id), payload, node_id=interface.node_id,
        default_name=f"{interface.name} latency", interface_id=interface.id,
    )
    commit_unique_or_conflict(db, "link monitor already exists for this interface")
    db.refresh(monitor)
    return monitor_read_basic(monitor)


@router.get("/api/connection-endpoints/{endpoint_id}/link-monitor", response_model=schemas.LinkMonitorRead | None)
def get_connection_endpoint_link_monitor(endpoint_id: PathId, db: Session = Depends(get_db)) -> schemas.LinkMonitorRead | None:
    """读取通用连接端点绑定的链路监测目标。"""

    endpoint = db.get(models.ConnectionEndpoint, endpoint_id)
    if endpoint is None:
        raise HTTPException(status_code=404, detail="connection endpoint not found")
    monitor = connection_endpoint_monitor(db, endpoint_id)
    return monitor_read(db, monitor) if monitor else None


@router.post("/api/connection-endpoints/{endpoint_id}/link-monitor", response_model=schemas.LinkMonitorRead)
def upsert_connection_endpoint_link_monitor(
    endpoint_id: PathId,
    payload: schemas.LinkMonitorCreate,
    db: Session = Depends(get_db),
) -> schemas.LinkMonitorRead:
    """创建或覆盖通用连接端点的链路监测目标。"""

    ensure_sqlite_transaction(db, immediate=True)
    endpoint = db.get(models.ConnectionEndpoint, endpoint_id, with_for_update=True, populate_existing=True)
    if endpoint is None:
        raise HTTPException(status_code=404, detail="connection endpoint not found")
    require_online_node(db, endpoint.node_id)
    monitor = configure_monitor(
        db, connection_endpoint_monitor(db, endpoint_id), payload, node_id=endpoint.node_id,
        default_name=f"{endpoint.interface_name} latency", endpoint_id=endpoint.id,
    )
    commit_unique_or_conflict(db, "link monitor already exists for this endpoint")
    db.refresh(monitor)
    return monitor_read_basic(monitor)


@router.patch("/api/link-monitors/{monitor_id}", response_model=schemas.LinkMonitorRead)
def update_link_monitor(
    monitor_id: PathId,
    payload: schemas.LinkMonitorUpdate,
    db: Session = Depends(get_db),
) -> schemas.LinkMonitorRead:
    """修改链路监测目标。"""

    ensure_sqlite_transaction(db, immediate=True)
    monitor = db.get(models.LinkMonitor, monitor_id, with_for_update=True, populate_existing=True)
    if monitor is None:
        raise HTTPException(status_code=404, detail="link monitor not found")
    require_online_node(db, monitor.node_id)
    current = schemas.LinkMonitorCreate.model_validate(monitor, from_attributes=True)
    changes = payload.model_dump(exclude_unset=True)
    configured = current.model_copy(update=changes)
    configure_monitor(db, monitor, configured, node_id=monitor.node_id, default_name=monitor.name)
    db.commit()
    db.refresh(monitor)
    return monitor_read_basic(monitor)


@router.delete("/api/link-monitors/{monitor_id}")
def delete_link_monitor(monitor_id: PathId, db: Session = Depends(get_db)) -> dict[str, str]:
    """删除链路监测目标及历史样本。"""

    ensure_sqlite_transaction(db, immediate=True)
    monitor = db.get(models.LinkMonitor, monitor_id, with_for_update=True, populate_existing=True)
    if monitor is None:
        raise HTTPException(status_code=404, detail="link monitor not found")
    delete_link_monitors_where(db, models.LinkMonitor.id == monitor_id)
    db.commit()
    return {"status": "deleted"}


@router.get("/api/link-monitors/{monitor_id}/samples", response_model=schemas.LinkMonitorSamplesResponse)
def get_link_monitor_samples(
    monitor_id: PathId,
    window: str | None = "1h",
    db: Session = Depends(get_db),
) -> schemas.LinkMonitorSamplesResponse:
    """读取链路监测历史样本，用于前端绘图。"""

    monitor = db.get(models.LinkMonitor, monitor_id)
    if monitor is None:
        raise HTTPException(status_code=404, detail="link monitor not found")
    parsed_window = min(parse_monitor_window(window), timedelta(days=monitor.retention_days))
    samples = recent_samples(db, monitor_id, parsed_window, LINK_MONITOR_SAMPLE_LIMIT)
    summary = summarize_samples(monitor, samples)
    monitor_data = schemas.LinkMonitorRead.model_validate(monitor)
    monitor_data.summary = summary
    return schemas.LinkMonitorSamplesResponse(
        monitor=monitor_data,
        summary=summary,
        samples=[schemas.LinkMonitorSampleRead.model_validate(sample) for sample in samples],
    )
