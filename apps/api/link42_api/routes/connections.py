"""统一连接读取与 GRE 配置和部署。"""

from __future__ import annotations

from ipaddress import ip_address
import logging

from fastapi import APIRouter, Depends, HTTPException
from link42_common.connection_types import (
    CONNECTION_TYPE_GRE,
    CONNECTION_TYPE_WIREGUARD,
    GRE_TASKS,
)
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from .. import models, schemas
from ..connection_cleanup import track_cleanup
from ..connection_state import gre_connection_status, set_extra_value
from ..connection_views import (
    gre_connection_read,
    parse_connection_ref,
    wireguard_connection_read,
)
from ..database import get_db
from ..gre_service import (
    cancel_pending_gre_deployment_tasks,
    create_connection_endpoint_task,
    enqueue_gre_apply_and_start,
    enqueue_gre_start,
    get_gre_connection_or_404,
    gre_effective_mtu,
    gre_outer_ip_version,
    gre_outer_mapping,
    gre_protocol_config,
    manual_gre_protocol_config,
    require_gre_supported,
    require_retargetable_gre,
    running_gre_deployment_task_id,
    validate_gre_payload,
    validate_manual_gre_payload,
)
from ..interface_lifecycle import (
    ensure_unique_interface_name,
    record_rename,
    require_not_stopping,
)
from ..monitoring import delete_link_monitors_where, load_monitor_summaries
from ..node_runtime import json_object, require_online_node, require_task_supported
from ..revisions import HttpResponse, RevisionHeader, check_revision, gre_revision, set_revision
from ..schemas.validation import PathId
from ..task_queue import cancel_pending_config_tasks
from ..wireguard_configs import get_wireguard_config_or_404
from ..write_conflicts import commit_unique_or_conflict, flush_unique_or_conflict

router = APIRouter(tags=["连接"])
logger = logging.getLogger(__name__)


def _gre_id(ref: str) -> int:
    protocol_type, item_id = parse_connection_ref(ref)
    if protocol_type != CONNECTION_TYPE_GRE:
        raise HTTPException(status_code=400, detail="use wireguard API for WireGuard connections")
    return item_id


def _deployment_mtu(mtu: int | None, version: int, *groups: list[str]) -> int:
    """只有隧道内配置 IPv6 地址才要求最小 MTU，外层地址族决定默认值。"""

    effective = gre_effective_mtu(mtu, version)
    if effective < 1280 and any(":" in ip for group in groups for ip in group):
        raise HTTPException(status_code=400, detail="IPv6 GRE MTU must be at least 1280")
    return effective


def _managed_settings(
    db: Session, payload: schemas.GreManagedConnectionUpdate, local_id: int, peer_id: int,
) -> tuple[dict[str, str], int]:
    outer = gre_outer_mapping(payload)
    version = gre_outer_ip_version(list(outer.values()))
    mtu = _deployment_mtu(payload.mtu, version, payload.local_tunnel_ips, payload.peer_tunnel_ips)
    # 两个方向的创建请求应按同一顺序取得节点锁，并在锁内复核在线状态、能力。
    for node_id in sorted((local_id, peer_id)):
        require_gre_supported(require_online_node(db, node_id, writing=True), version)
    return outer, mtu


def _manual_settings(db: Session, node_id: int, payload: schemas.GreManualConnectionCreate) -> int:
    version = gre_outer_ip_version([payload.outer_local_ip, payload.outer_remote_ip])
    mtu = _deployment_mtu(payload.mtu, version, payload.tunnel_ips)
    require_gre_supported(require_online_node(db, node_id, writing=True), version)
    return mtu


def _save_connection(db: Session, connection: models.Connection) -> schemas.ConnectionRead:
    """在锁内固定响应。提交后再按 ID 查询可能读到刚删除或复用主键的另一条连接。"""

    response = gre_connection_read(db, connection)
    commit_unique_or_conflict(db, "connection update conflicts with an existing record")
    return response


def _cancel_stale_reads(db: Session, endpoint: models.ConnectionEndpoint) -> None:
    """改名或清理后旧查询不再代表期望设备，旧名称也可能被再次使用。"""

    cancel_pending_config_tasks(
        db, endpoint, [GRE_TASKS.status, GRE_TASKS.read_config], "GRE device changed or removed",
    )


def _rename_endpoint(db: Session, endpoint: models.ConnectionEndpoint, name: str) -> None:
    if endpoint.interface_name == name:
        return
    require_retargetable_gre(endpoint)
    record_rename(db, endpoint, name)
    # OpenWrt 在不同外层地址族使用 gre4- / gre6-，连续改名只保留最初的设备信息。
    previous = json_object(endpoint.extras).get("previous_interface_name")
    if previous == endpoint.interface_name:
        outer = json_object(endpoint.protocol_config).get("outer_local_ip")
        family = ("6" if ":" in outer else "4") if isinstance(outer, str) else None
        set_extra_value(endpoint, "previous_outer_ip_version", family)
    elif not previous:
        set_extra_value(endpoint, "previous_outer_ip_version", None)
    _cancel_stale_reads(db, endpoint)
    endpoint.interface_name = name


@router.get("/api/protocols", response_model=list[schemas.ConnectionProtocolRead])
def list_protocols() -> list[schemas.ConnectionProtocolRead]:
    """返回当前主控支持创建或展示的连接协议。"""

    return [
        schemas.ConnectionProtocolRead(
            type=CONNECTION_TYPE_WIREGUARD,
            label="WireGuard",
            description="加密的 UDP 点对点隧道，适合大多数跨公网或 NAT 场景。",
            managed=True,
        ),
        schemas.ConnectionProtocolRead(
            type=CONNECTION_TYPE_GRE,
            label="GRE",
            description="GRE L3 隧道，支持 IPv4 或 IPv6 外层，不加密，需要中间网络放行 GRE。",
            managed=True,
            warnings=[
                "GRE 不加密，请勿直接承载敏感流量",
                "GRE over IPv4 需要协议 47 放行，普通 NAT 环境通常不可用；GRE over IPv6 需要端到端 IPv6 可达",
                "OpenWrt 节点创建 GRE 后需要把 GRE 地址接口加入合适的防火墙 zone，否则入向流量可能被防火墙拒绝",
            ],
        ),
    ]


@router.get("/api/nodes/{node_id}/connections", response_model=list[schemas.ConnectionRead])
def list_node_connections(node_id: PathId, db: Session = Depends(get_db)) -> list[schemas.ConnectionRead]:
    """列出节点下的通用连接，包含旧 WireGuard 映射和新 GRE 连接。"""

    if db.get(models.Node, node_id) is None:
        raise HTTPException(status_code=404, detail="node not found")
    wireguard_interfaces = list(
        db.scalars(
            select(models.WireGuardInterface)
            .options(
                selectinload(models.WireGuardInterface.node),
                selectinload(models.WireGuardInterface.peers),
            )
            .where(models.WireGuardInterface.node_id == node_id)
            .order_by(models.WireGuardInterface.name)
        )
    )
    gre_connections = list(
        db.scalars(
            select(models.Connection)
            .options(
                selectinload(models.Connection.endpoints).selectinload(models.ConnectionEndpoint.node),
            )
            .join(models.ConnectionEndpoint)
            .where(
                models.Connection.protocol_type == CONNECTION_TYPE_GRE,
                models.ConnectionEndpoint.node_id == node_id,
            )
            .order_by(models.Connection.id)
        ).unique()
    )
    peer_ids = {
        p.peer_interface_id for interface in wireguard_interfaces for p in interface.peers
        if p.source == "managed-node" and p.peer_interface_id
    }
    peers = {
        item.id: item for item in db.scalars(
            select(models.WireGuardInterface)
            .options(selectinload(models.WireGuardInterface.node), selectinload(models.WireGuardInterface.peers))
            .where(models.WireGuardInterface.id.in_(peer_ids))
        )
    } if peer_ids else {}
    summaries = load_monitor_summaries(
        db, interface_ids=[interface.id for interface in wireguard_interfaces] + list(peers),
        endpoint_ids=[ep.id for link in gre_connections for ep in link.endpoints],
    )
    connections = [
        wireguard_connection_read(db, interface, summaries, peers) for interface in wireguard_interfaces
    ]
    connections.extend(gre_connection_read(db, connection, summaries) for connection in gre_connections)
    return connections


@router.post("/api/nodes/{node_id}/connections/managed", response_model=schemas.ConnectionRead)
def create_managed_connection(
    node_id: PathId,
    payload: schemas.GreManagedConnectionCreate,
    db: Session = Depends(get_db),
) -> schemas.ConnectionRead:
    """创建受管 GRE 连接，并下发双方部署启动任务。"""

    if node_id == payload.peer_node_id:
        raise HTTPException(status_code=400, detail="peer node must be different")
    validate_gre_payload(payload)
    outer, mtu = _managed_settings(db, payload, node_id, payload.peer_node_id)
    ensure_unique_interface_name(db, node_id, payload.local_interface_name)
    ensure_unique_interface_name(db, payload.peer_node_id, payload.peer_interface_name)
    connection = models.Connection(
        protocol_type=CONNECTION_TYPE_GRE,
        name=f"{payload.local_interface_name} <-> {payload.peer_interface_name}",
        source="managed-node",
        managed=True,
        status="starting",
    )
    local_endpoint = models.ConnectionEndpoint(
        connection=connection,
        node_id=node_id,
        role="local",
        interface_name=payload.local_interface_name,
        tunnel_ips=payload.local_tunnel_ips,
        mtu=mtu,
        routes=payload.local_routes,
        runtime_status="starting",
        protocol_config=gre_protocol_config(outer["local_bind_ip"], outer["local_remote_ip"], payload),
    )
    peer_endpoint = models.ConnectionEndpoint(
        connection=connection,
        node_id=payload.peer_node_id,
        role="peer",
        interface_name=payload.peer_interface_name,
        tunnel_ips=payload.peer_tunnel_ips,
        mtu=mtu,
        routes=payload.peer_routes,
        runtime_status="starting",
        protocol_config=gre_protocol_config(outer["peer_bind_ip"], outer["peer_remote_ip"], payload),
    )
    db.add_all([connection, local_endpoint, peer_endpoint])
    flush_unique_or_conflict(db, "interface name already exists on node")
    enqueue_gre_apply_and_start(db, local_endpoint)
    enqueue_gre_apply_and_start(db, peer_endpoint)
    response = _save_connection(db, connection)
    logger.info("创建 GRE 连接 connection_id=%s node_ids=%s", response.id, [node_id, payload.peer_node_id])
    return response


@router.post("/api/nodes/{node_id}/connections/manual", response_model=schemas.ConnectionRead)
def create_manual_connection(
    node_id: PathId,
    payload: schemas.GreManualConnectionCreate,
    db: Session = Depends(get_db),
) -> schemas.ConnectionRead:
    """创建仅由当前节点 Agent 管理的单端 GRE 连接。"""

    validate_manual_gre_payload(payload)
    mtu = _manual_settings(db, node_id, payload)
    ensure_unique_interface_name(db, node_id, payload.interface_name)
    connection_name = payload.interface_name
    if payload.peer_interface_name:
        connection_name = f"{payload.interface_name} -> {payload.peer_interface_name}"
    connection = models.Connection(
        protocol_type=CONNECTION_TYPE_GRE,
        name=connection_name,
        source="created",
        managed=True,
        status="starting",
    )
    endpoint = models.ConnectionEndpoint(
        connection=connection,
        node_id=node_id,
        role="local",
        interface_name=payload.interface_name,
        tunnel_ips=payload.tunnel_ips,
        mtu=mtu,
        routes=payload.routes,
        runtime_status="starting",
        protocol_config=manual_gre_protocol_config(payload),
    )
    db.add_all([connection, endpoint])
    flush_unique_or_conflict(db, "interface name already exists on node")
    enqueue_gre_apply_and_start(db, endpoint)
    response = _save_connection(db, connection)
    logger.info("创建手动 GRE 连接 connection_id=%s node_id=%s", response.id, node_id)
    return response


@router.get("/api/connections/{raw_connection_ref}", response_model=schemas.ConnectionRead)
def get_connection(
    raw_connection_ref: str, db: Session = Depends(get_db), response: HttpResponse = None,
) -> schemas.ConnectionRead:
    """读取通用连接详情。"""

    protocol_type, item_id = parse_connection_ref(raw_connection_ref)
    if protocol_type == CONNECTION_TYPE_WIREGUARD:
        interface = get_wireguard_config_or_404(item_id, db)
        return wireguard_connection_read(db, interface)
    result = gre_connection_read(db, get_gre_connection_or_404(db, item_id))
    if result.revision:
        set_revision(response, result.revision)
    return result


@router.patch("/api/connections/{raw_connection_ref}", response_model=schemas.ConnectionRead)
def update_connection(
    raw_connection_ref: str,
    payload: schemas.GreManagedConnectionUpdate,
    db: Session = Depends(get_db),
    revision: RevisionHeader = None,
) -> schemas.ConnectionRead:
    """编辑双端受管 GRE 连接并重新下发双方配置。"""

    item_id = _gre_id(raw_connection_ref)
    validate_gre_payload(payload)
    connection = get_gre_connection_or_404(db, item_id, writing=True)
    if revision is not None:
        check_revision(revision, gre_revision(connection))
    endpoints = sorted(connection.endpoints, key=lambda endpoint: 0 if endpoint.role == "local" else 1)
    if len(endpoints) != 2:
        raise HTTPException(status_code=400, detail="use manual GRE API for single-endpoint connections")
    local_endpoint, peer_endpoint = endpoints
    if (
        local_endpoint.role != "local" or peer_endpoint.role != "peer"
        or local_endpoint.node_id == peer_endpoint.node_id
    ):
        raise HTTPException(status_code=409, detail="invalid managed GRE endpoints")
    require_not_stopping(db, local_endpoint)
    require_not_stopping(db, peer_endpoint)
    outer, mtu = _managed_settings(db, payload, local_endpoint.node_id, peer_endpoint.node_id)
    ensure_unique_interface_name(
        db,
        local_endpoint.node_id,
        payload.local_interface_name,
        exclude_connection_endpoint_id=local_endpoint.id,
    )
    ensure_unique_interface_name(
        db,
        peer_endpoint.node_id,
        payload.peer_interface_name,
        exclude_connection_endpoint_id=peer_endpoint.id,
    )
    _rename_endpoint(db, local_endpoint, payload.local_interface_name)
    _rename_endpoint(db, peer_endpoint, payload.peer_interface_name)
    local_endpoint.tunnel_ips = payload.local_tunnel_ips
    local_endpoint.mtu = mtu
    local_endpoint.routes = payload.local_routes
    local_endpoint.protocol_config = gre_protocol_config(outer["local_bind_ip"], outer["local_remote_ip"], payload)
    peer_endpoint.tunnel_ips = payload.peer_tunnel_ips
    peer_endpoint.mtu = mtu
    peer_endpoint.routes = payload.peer_routes
    peer_endpoint.protocol_config = gre_protocol_config(outer["peer_bind_ip"], outer["peer_remote_ip"], payload)
    connection.name = f"{payload.local_interface_name} <-> {payload.peer_interface_name}"
    connection.status = "starting"
    enqueue_gre_apply_and_start(db, local_endpoint)
    enqueue_gre_apply_and_start(db, peer_endpoint)
    response = _save_connection(db, connection)
    logger.info("更新 GRE 连接 connection_id=%s", response.id)
    return response


@router.patch("/api/connections/{raw_connection_ref}/manual", response_model=schemas.ConnectionRead)
def update_manual_connection(
    raw_connection_ref: str,
    payload: schemas.GreManualConnectionUpdate,
    db: Session = Depends(get_db),
    revision: RevisionHeader = None,
) -> schemas.ConnectionRead:
    """编辑单端手动 GRE 连接并重新下发当前节点配置。"""

    item_id = _gre_id(raw_connection_ref)
    validate_manual_gre_payload(payload)
    connection = get_gre_connection_or_404(db, item_id, writing=True)
    if revision is not None:
        check_revision(revision, gre_revision(connection))
    endpoints = list(connection.endpoints)
    if len(endpoints) != 1 or connection.source != "created":
        raise HTTPException(status_code=400, detail="connection is not a manual GRE connection")
    endpoint = endpoints[0]
    require_not_stopping(db, endpoint)
    mtu = _manual_settings(db, endpoint.node_id, payload)
    ensure_unique_interface_name(
        db,
        endpoint.node_id,
        payload.interface_name,
        exclude_connection_endpoint_id=endpoint.id,
    )
    _rename_endpoint(db, endpoint, payload.interface_name)
    endpoint.tunnel_ips = payload.tunnel_ips
    endpoint.mtu = mtu
    endpoint.routes = payload.routes
    endpoint.protocol_config = manual_gre_protocol_config(payload)
    connection.name = payload.interface_name
    if payload.peer_interface_name:
        connection.name = f"{payload.interface_name} -> {payload.peer_interface_name}"
    connection.status = "starting"
    enqueue_gre_apply_and_start(db, endpoint)
    response = _save_connection(db, connection)
    logger.info("更新手动 GRE 连接 connection_id=%s", response.id)
    return response


def _validate_stored_endpoint(endpoint: models.ConnectionEndpoint) -> int:
    """启动会重新部署持久化的端点。旧库也要校验完整的地址、路由和协议参数。"""

    config = json_object(endpoint.protocol_config)
    try:
        key = config.get("key")
        snapshot = schemas.GreManualConnectionCreate.model_validate({
            "interface_name": endpoint.interface_name,
            "tunnel_ips": endpoint.tunnel_ips,
            "routes": endpoint.routes,
            "mtu": endpoint.mtu,
            "outer_local_ip": config.get("outer_local_ip"),
            "outer_remote_ip": config.get("outer_remote_ip"),
            "gre_key": str(key) if type(key) is int else key,
            "ttl": config.get("ttl"),
            "pmtudisc": config.get("pmtudisc", True),
            "encaplimit": config.get("encaplimit"),
        }, strict=True)
        local = ip_address(snapshot.outer_local_ip)
        remote = ip_address(snapshot.outer_remote_ip)
        if local == remote or local.version != remote.version:
            raise ValueError("invalid GRE address pair")
        if local.version == 4 and (
            snapshot.encaplimit is not None or (snapshot.ttl is not None and not snapshot.pmtudisc)
        ):
            raise ValueError("invalid IPv4 GRE options")
        _deployment_mtu(snapshot.mtu, local.version, snapshot.tunnel_ips)
        return local.version
    except ValueError as exc:
        raise HTTPException(status_code=409, detail="invalid stored GRE endpoint") from exc


def _control_connection(db: Session, ref: str, task_type: str, revision: str | None) -> models.Connection:
    """先校验所有端点，再取消或创建任务，避免第二端不可用时更改第一端。"""

    connection = get_gre_connection_or_404(db, _gre_id(ref), writing=True)
    if revision is not None:
        check_revision(revision, gre_revision(connection))
    if not connection.endpoints and task_type != GRE_TASKS.delete_config:
        raise HTTPException(status_code=409, detail="GRE connection has no endpoints")
    for endpoint in connection.endpoints:
        node = require_online_node(db, endpoint.node_id)
        require_task_supported(node, task_type)
        if task_type == GRE_TASKS.start:
            require_not_stopping(db, endpoint)
            require_gre_supported(node, _validate_stored_endpoint(endpoint))
    return connection


def _queue_stop(db: Session, endpoint: models.ConnectionEndpoint) -> models.AgentTask:
    cancel_pending_gre_deployment_tasks(db, endpoint.id)
    running_id = running_gre_deployment_task_id(db, endpoint.id)
    # 重复停止时旧部署可能刚失败。保留原有等待关系及失败后的清理许可。
    options: dict[str, int | bool] = {"continue_after_dependency_failure": True}
    if running_id is not None:
        options["depends_on_task_id"] = running_id
    return create_connection_endpoint_task(db, endpoint, GRE_TASKS.stop, options, update_pending_payload=True)


@router.post("/api/connections/{raw_connection_ref}/start", response_model=schemas.ConnectionRead)
def start_connection(
    raw_connection_ref: str, db: Session = Depends(get_db), revision: RevisionHeader = None,
) -> schemas.ConnectionRead:
    """启动 GRE 连接的全部受管端点。"""

    connection = _control_connection(db, raw_connection_ref, GRE_TASKS.start, revision)
    for endpoint in connection.endpoints:
        enqueue_gre_start(db, endpoint)
    connection.status = gre_connection_status(connection)
    response = _save_connection(db, connection)
    logger.info("启动 GRE 连接 connection_id=%s", response.id)
    return response


@router.post("/api/connections/{raw_connection_ref}/stop", response_model=schemas.ConnectionRead)
def stop_connection(
    raw_connection_ref: str, db: Session = Depends(get_db), revision: RevisionHeader = None,
) -> schemas.ConnectionRead:
    """停止 GRE 连接的全部受管端点。"""

    connection = _control_connection(db, raw_connection_ref, GRE_TASKS.stop, revision)
    for endpoint in connection.endpoints:
        _queue_stop(db, endpoint)
        endpoint.runtime_status = "stopping"
    connection.status = "stopping"
    response = _save_connection(db, connection)
    logger.info("停止 GRE 连接 connection_id=%s", response.id)
    return response


@router.post("/api/connections/{raw_connection_ref}/refresh-status", response_model=schemas.ConnectionRead)
def refresh_connection_status(
    raw_connection_ref: str, db: Session = Depends(get_db), revision: RevisionHeader = None,
) -> schemas.ConnectionRead:
    """刷新 GRE 连接全部受管端点的运行状态。"""

    connection = _control_connection(db, raw_connection_ref, GRE_TASKS.status, revision)
    for endpoint in connection.endpoints:
        create_connection_endpoint_task(db, endpoint, GRE_TASKS.status, update_pending_payload=True)
    response = _save_connection(db, connection)
    logger.info("刷新 GRE 连接状态 connection_id=%s", response.id)
    return response


@router.delete("/api/connections/{raw_connection_ref}")
def delete_connection(
    raw_connection_ref: str, db: Session = Depends(get_db), revision: RevisionHeader = None,
) -> dict[str, str]:
    """删除 GRE 连接记录，并向全部受管端点下发清理任务。"""

    connection = _control_connection(db, raw_connection_ref, GRE_TASKS.delete_config, revision)
    connection_id = connection.id
    endpoints = list(connection.endpoints)
    for endpoint in endpoints:
        _cancel_stale_reads(db, endpoint)
        stop_task = _queue_stop(db, endpoint)
        task = create_connection_endpoint_task(
            db, endpoint, GRE_TASKS.delete_config, {"depends_on_task_id": stop_task.id},
        )
        track_cleanup(db, endpoint, task.id)
    delete_link_monitors_where(
        db,
        models.LinkMonitor.connection_endpoint_id.in_([endpoint.id for endpoint in endpoints]),
    )
    db.delete(connection)
    db.commit()
    logger.info("删除 GRE 连接 connection_id=%s", connection_id)
    return {"status": "deleted"}
