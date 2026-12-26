"""WireGuard 单端配置和 Peer 操作，保留旧 interfaces 路径。"""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import delete, select
from sqlalchemy.orm import Session, selectinload

from .. import models, schemas
from ..connection_cleanup import track_cleanup
from ..connection_drivers import connection_driver_for_interface
from ..connection_state import set_extra_value
from ..database import ensure_sqlite_transaction, get_db
from ..import_candidates import mark_import_candidate_available_for_interface
from ..interface_lifecycle import (
    active_interface_name,
    ensure_unique_interface_name,
    owns_wireguard_config,
    record_rename,
    require_not_stopping,
)
from ..middleware_deployment import (
    enqueue_retained_middleware_cleanup,
    enqueue_retained_middleware_start,
    enqueue_retained_middleware_stop,
)
from ..monitoring import delete_link_monitors_where, load_monitor_summaries
from ..node_runtime import json_object, node_uses_openwrt_uci, require_online_node
from ..revisions import HttpResponse, RevisionHeader, check_revision, set_revision, wireguard_revision
from ..schemas.validation import PathId
from ..wireguard_configs import (
    apply_peer_fields,
    get_unique_peer,
    get_wireguard_config_or_404,
    interface_read,
    set_unique_peer,
    should_delete_node_config_file,
    validate_wireguard_ipv6_mtu,
)
from ..wireguard_plans import require_individual_config
from ..wireguard_service import CLEARED_SECRET_REF
from ..wireguard_tasks import (
    _after,
    cancel_draft_interface_change_plans,
    cancel_pending_interface_deployment_tasks,
    enqueue_interface_task_once,
    enqueue_interface_task_once_with_task,
    has_active_interface_task,
    queue_interface_stop,
    require_stopped_for_delete,
)
from ..write_conflicts import flush_unique_or_conflict

router = APIRouter(tags=["WireGuard 单端"])
logger = logging.getLogger(__name__)


def _can_observe_config(interface: models.WireGuardInterface) -> bool:
    return (interface.source == "imported" and not interface.managed) or owns_wireguard_config(interface)


@router.post("/api/nodes/{node_id}/wireguard/interfaces", response_model=schemas.InterfaceRead)
@router.post("/api/nodes/{node_id}/wireguard/configs", response_model=schemas.InterfaceRead)
def create_interface(
    node_id: PathId,
    payload: schemas.InterfaceCreate,
    db: Session = Depends(get_db),
    response: HttpResponse = None,
) -> models.WireGuardInterface | schemas.InterfaceRead:
    """在指定节点上创建 WireGuard 点对点配置期望状态。"""
    validate_wireguard_ipv6_mtu(payload.mtu, payload.tunnel_ips)
    require_online_node(db, node_id)

    ensure_unique_interface_name(db, node_id, payload.name)

    interface = models.WireGuardInterface(
        node_id=node_id,
        name=payload.name,
        tunnel_ips=payload.tunnel_ips,
        listen_port=payload.listen_port,
        private_key_ref="local-db" if payload.private_key else None,
        private_key_value=payload.private_key,
        public_key=payload.public_key,
        mtu=payload.mtu,
        table_name=payload.table_name,
        dns=payload.dns,
        source="created",
        managed=True,
        extras={"node_config_owned": False},
    )
    set_extra_value(interface, "custom_config", payload.interface_custom_config)
    if payload.peer is not None:
        peer = models.WireGuardPeer()
        apply_peer_fields(peer, payload.peer)
        interface.peers.append(peer)
    db.add(interface)
    flush_unique_or_conflict(db, "interface name already exists on node")
    result = interface_read(db, interface) if response is not None else interface
    if isinstance(result, schemas.InterfaceRead) and result.revision:
        set_revision(response, result.revision)
    db.commit()
    return result


@router.get("/api/nodes/{node_id}/wireguard/interfaces", response_model=list[schemas.InterfaceRead])
@router.get("/api/nodes/{node_id}/wireguard/configs", response_model=list[schemas.InterfaceRead])
def list_interfaces(node_id: PathId, db: Session = Depends(get_db)) -> list[schemas.InterfaceRead]:
    """列出指定节点上的 WireGuard 点对点配置。"""
    if db.get(models.Node, node_id) is None:
        raise HTTPException(status_code=404, detail="node not found")
    interfaces = list(
        db.scalars(
            select(models.WireGuardInterface)
            .options(selectinload(models.WireGuardInterface.peers))
            .where(models.WireGuardInterface.node_id == node_id)
            .order_by(models.WireGuardInterface.name)
        )
    )
    summaries = load_monitor_summaries(db, interface_ids=[interface.id for interface in interfaces])
    return [interface_read(db, interface, summaries) for interface in interfaces]


@router.get("/api/wireguard/interfaces/{interface_id}", response_model=schemas.InterfaceRead)
@router.get("/api/wireguard/configs/{interface_id}", response_model=schemas.InterfaceRead)
def get_interface(
    interface_id: PathId, db: Session = Depends(get_db), response: HttpResponse = None,
) -> schemas.InterfaceRead:
    """读取单个 WireGuard 点对点配置。"""
    ensure_sqlite_transaction(db)
    interface = db.scalar(
        select(models.WireGuardInterface)
        .options(selectinload(models.WireGuardInterface.peers))
        .where(models.WireGuardInterface.id == interface_id)
    )
    if interface is None:
        raise HTTPException(status_code=404, detail="interface not found")
    result = interface_read(db, interface)
    if result.revision:
        set_revision(response, result.revision)
    return result


@router.patch("/api/wireguard/interfaces/{interface_id}", response_model=schemas.InterfaceRead)
@router.patch("/api/wireguard/configs/{interface_id}", response_model=schemas.InterfaceRead)
def update_interface(
    interface_id: PathId,
    payload: schemas.InterfaceUpdate,
    db: Session = Depends(get_db),
    revision: RevisionHeader = None,
    response: HttpResponse = None,
) -> models.WireGuardInterface | schemas.InterfaceRead:
    """修改已有 WireGuard 点对点配置的期望状态。"""

    interface = get_wireguard_config_or_404(interface_id, db, writing=True)
    if revision is not None:
        check_revision(revision, wireguard_revision(interface))
    require_individual_config(interface)
    require_online_node(db, interface.node_id)
    fields = payload.model_fields_set
    validate_wireguard_ipv6_mtu(
        payload.mtu if "mtu" in fields else interface.mtu,
        payload.tunnel_ips if "tunnel_ips" in fields else interface.tunnel_ips,
    )
    ensure_unique_interface_name(db, interface.node_id, payload.name, exclude_interface_id=interface.id)

    record_rename(db, interface, payload.name)
    interface.name = payload.name
    for field in ("tunnel_ips", "listen_port", "public_key", "mtu", "table_name", "dns"):
        if field in fields:
            setattr(interface, field, getattr(payload, field))
    if payload.private_key:
        interface.private_key_ref = "local-db"
        interface.private_key_value = payload.private_key
    elif payload.clear_private_key:
        interface.private_key_ref = CLEARED_SECRET_REF
        interface.private_key_value = None
    if "interface_custom_config" in fields:
        set_extra_value(interface, "custom_config", payload.interface_custom_config)
    flush_unique_or_conflict(db, "interface name already exists on node")
    result = interface_read(db, interface) if response is not None else interface
    if isinstance(result, schemas.InterfaceRead) and result.revision:
        set_revision(response, result.revision)
    db.commit()
    return result


@router.post("/api/wireguard/interfaces/{interface_id}/peers", response_model=schemas.PeerRead)
def create_peer(
    interface_id: PathId,
    payload: schemas.PeerCreate,
    db: Session = Depends(get_db),
    revision: RevisionHeader = None,
    response: HttpResponse = None,
) -> models.WireGuardPeer | schemas.PeerRead:
    """兼容旧接口：设置 WireGuard 配置的唯一对端。"""

    return set_unique_peer(interface_id, payload, db, revision=revision, response=response)


@router.put("/api/wireguard/configs/{config_id}/peer", response_model=schemas.PeerRead)
def put_config_peer(
    config_id: PathId,
    payload: schemas.PeerCreate,
    db: Session = Depends(get_db),
    revision: RevisionHeader = None,
    response: HttpResponse = None,
) -> models.WireGuardPeer | schemas.PeerRead:
    """设置 WireGuard 点对点配置的唯一对端。"""

    return set_unique_peer(config_id, payload, db, revision=revision, response=response)


@router.get("/api/wireguard/configs/{config_id}/peer", response_model=schemas.PeerRead | None)
def get_config_peer(
    config_id: PathId, db: Session = Depends(get_db), response: HttpResponse = None,
) -> models.WireGuardPeer | None:
    """读取 WireGuard 点对点配置的唯一对端。"""

    ensure_sqlite_transaction(db)
    interface = get_wireguard_config_or_404(config_id, db)
    if response is not None:
        set_revision(response, wireguard_revision(interface))
    return min(interface.peers, key=lambda peer: peer.id, default=None)


@router.delete("/api/wireguard/configs/{config_id}/peer")
def delete_config_peer(
    config_id: PathId, db: Session = Depends(get_db), revision: RevisionHeader = None, response: HttpResponse = None,
) -> dict[str, str]:
    """删除 WireGuard 点对点配置的唯一对端。"""

    interface = get_wireguard_config_or_404(config_id, db, writing=True)
    if revision is not None:
        check_revision(revision, wireguard_revision(interface))
    require_individual_config(interface)
    require_online_node(db, interface.node_id)
    db.execute(delete(models.WireGuardPeer).where(models.WireGuardPeer.interface_id == config_id))
    if response is not None:
        db.expire(interface, ["peers"])
        set_revision(response, wireguard_revision(interface))
    db.commit()
    return {"status": "deleted"}


@router.get("/api/wireguard/interfaces/{interface_id}/peers", response_model=list[schemas.PeerRead])
def list_peers(interface_id: PathId, db: Session = Depends(get_db)) -> list[models.WireGuardPeer]:
    """列出指定 WireGuard 配置下的对端；第一版最多返回一条。"""
    peer = get_unique_peer(interface_id, db)
    return [peer] if peer is not None else []


@router.post("/api/wireguard/configs/{interface_id}/refresh-deployed", response_model=schemas.InterfaceRead)
def refresh_deployed_config(
    interface_id: PathId, db: Session = Depends(get_db), revision: RevisionHeader = None,
) -> models.WireGuardInterface:
    """请求 Agent 读取节点上的当前配置，供下一次部署计划生成真实 diff。"""

    interface = get_wireguard_config_or_404(interface_id, db, writing=True)
    if revision is not None:
        check_revision(revision, wireguard_revision(interface))
    require_online_node(db, interface.node_id)
    if not _can_observe_config(interface):
        raise HTTPException(status_code=409, detail="wireguard config must be deployed before refresh")
    driver = connection_driver_for_interface(interface)
    enqueue_interface_task_once(db, interface, driver.tasks.read_config, {"interface_name": active_interface_name(interface)})
    db.commit()
    db.refresh(interface)
    return interface


@router.post("/api/wireguard/configs/{interface_id}/refresh-status", response_model=schemas.InterfaceRead)
def refresh_interface_status(interface_id: PathId, db: Session = Depends(get_db)) -> models.WireGuardInterface:
    """请求 Agent 刷新 WireGuard 接口运行状态。"""

    interface = get_wireguard_config_or_404(interface_id, db, writing=True)
    require_online_node(db, interface.node_id)
    if not _can_observe_config(interface):
        # 详情页自动刷新草稿时只显示本地状态，防止把节点上的同名设备误认成该草稿。
        return interface
    driver = connection_driver_for_interface(interface)
    enqueue_interface_task_once(db, interface, driver.tasks.status, {"interface_name": active_interface_name(interface)})
    db.commit()
    db.refresh(interface)
    return interface


@router.post("/api/wireguard/configs/{interface_id}/start", response_model=schemas.InterfaceRead)
def start_interface(
    interface_id: PathId, db: Session = Depends(get_db), revision: RevisionHeader = None,
) -> models.WireGuardInterface:
    """创建启动 WireGuard 接口的 Agent 任务。"""

    interface = get_wireguard_config_or_404(interface_id, db, writing=True)
    if revision is not None:
        check_revision(revision, wireguard_revision(interface))
    node = require_online_node(db, interface.node_id)
    require_individual_config(interface)
    require_not_stopping(db, interface)
    driver = connection_driver_for_interface(interface)
    if has_active_interface_task(db, interface_id, driver.tasks.apply_config):
        # 部署负责启动。此时按旧部署名排队会在改名完成后重新拉起已删除的设备。
        raise HTTPException(status_code=409, detail="a deployment is already active for this interface")
    if json_object(interface.extras).get("node_config_owned") is False or (
        not interface.deployed_config and not node_uses_openwrt_uci(node)
    ):
        raise HTTPException(status_code=400, detail="wireguard config must be deployed before start")
    if interface.runtime_status in ["running", "starting"]:
        return interface
    before_start = enqueue_retained_middleware_start(db, interface)
    if enqueue_interface_task_once(
        db, interface, driver.tasks.start, {"interface_name": active_interface_name(interface), **_after(before_start)},
    ):
        interface.runtime_status = "starting"
    db.commit()
    db.refresh(interface)
    return interface


@router.post("/api/wireguard/configs/{interface_id}/stop", response_model=schemas.InterfaceRead)
def stop_interface(
    interface_id: PathId, db: Session = Depends(get_db), revision: RevisionHeader = None,
) -> models.WireGuardInterface:
    """创建关闭 WireGuard 接口的 Agent 任务。"""

    interface = get_wireguard_config_or_404(interface_id, db, writing=True)
    if revision is not None:
        check_revision(revision, wireguard_revision(interface))
    require_online_node(db, interface.node_id)
    require_individual_config(interface)
    queue_interface_stop(db, interface)
    enqueue_retained_middleware_stop(db, interface)
    db.commit()
    db.refresh(interface)
    return interface


@router.delete("/api/wireguard/configs/{interface_id}")
def delete_interface(
    interface_id: PathId,
    db: Session = Depends(get_db),
    delete_node_config: bool = False,
    revision: RevisionHeader = None,
) -> dict[str, str]:
    """删除 WireGuard 配置；运行中的配置必须先关闭。"""

    interface = get_wireguard_config_or_404(interface_id, db, writing=True)
    if revision is not None:
        check_revision(revision, wireguard_revision(interface))
    if interface.source == "imported" and not interface.managed:
        mark_import_candidate_available_for_interface(db, interface)
        delete_link_monitors_where(db, models.LinkMonitor.interface_id == interface.id)
        cancel_draft_interface_change_plans(db, interface.id)
        db.delete(interface)
        db.commit()
        return {"status": "deleted"}

    require_individual_config(interface)
    require_online_node(db, interface.node_id)
    require_stopped_for_delete(db, interface)
    cancel_pending_interface_deployment_tasks(db, interface)
    prerequisite = enqueue_retained_middleware_cleanup(db, interface, delete_node_config=delete_node_config)
    mark_import_candidate_available_for_interface(db, interface, remove=delete_node_config)
    if delete_node_config and should_delete_node_config_file(interface):
        driver = connection_driver_for_interface(interface)
        _, task = enqueue_interface_task_once_with_task(
            db, interface, driver.tasks.delete_config,
            {"interface_name": active_interface_name(interface), **_after(prerequisite)},
        )
        prerequisite = task.id
    track_cleanup(db, interface, prerequisite)
    delete_link_monitors_where(db, models.LinkMonitor.interface_id == interface.id)
    cancel_draft_interface_change_plans(db, interface.id)
    db.delete(interface)
    db.commit()
    return {"status": "deleted"}
