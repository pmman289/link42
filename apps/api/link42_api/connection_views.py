"""通用连接引用、端点详情及两种协议的只读视图。"""

from __future__ import annotations

from fastapi import HTTPException
from link42_common.connection_types import (
    CONNECTION_TYPE_GRE,
    CONNECTION_TYPE_WIREGUARD,
)
from sqlalchemy.orm import Session

from . import models, schemas
from .revisions import gre_revision
from .connection_state import gre_connection_status
from .monitoring import MonitorSummaries, load_monitor_summaries
from .node_runtime import json_object
from .schemas.validation import parse_url_id


def connection_endpoint_ref(endpoint: models.ConnectionEndpoint) -> str:
    """返回通用连接端点引用。"""

    return f"{endpoint.connection.protocol_type}:{endpoint.id}"


def connection_ref(protocol_type: str, item_id: int) -> str:
    """返回通用连接引用。"""

    return f"{protocol_type}:{item_id}"


def parse_connection_ref(value: str) -> tuple[str, int]:
    """解析通用连接引用，格式为 protocol:id。"""

    protocol_type, separator, raw_id = value.partition(":")
    if separator != ":" or protocol_type not in {CONNECTION_TYPE_WIREGUARD, CONNECTION_TYPE_GRE}:
        raise HTTPException(status_code=404, detail="connection not found")
    try:
        item_id = parse_url_id(raw_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail="connection not found") from exc
    return protocol_type, item_id


def connection_endpoint_read(
    endpoint: models.ConnectionEndpoint, summaries: MonitorSummaries,
) -> schemas.ConnectionEndpointRead:
    """把数据库连接端点转成通用 API 响应。"""

    extras = json_object(endpoint.extras)
    return schemas.ConnectionEndpointRead(
        id=endpoint.id,
        endpoint_ref=connection_endpoint_ref(endpoint),
        node_id=endpoint.node_id,
        node_name=endpoint.node.name if endpoint.node else None,
        role=endpoint.role,
        interface_name=endpoint.interface_name,
        tunnel_ips=endpoint.tunnel_ips or [],
        mtu=endpoint.mtu,
        routes=endpoint.routes or [],
        runtime_status=endpoint.runtime_status,
        protocol_config=json_object(endpoint.protocol_config),
        last_error=str(extras.get("last_error") or "").strip() or None,
        monitor_summary=summaries.endpoints.get(endpoint.id),
    )


def gre_connection_read(
    db: Session, connection: models.Connection, summaries: MonitorSummaries | None = None,
) -> schemas.ConnectionRead:
    """把 GRE 连接转成通用 API 响应。"""

    endpoints = sorted(connection.endpoints, key=lambda endpoint: 0 if endpoint.role == "local" else 1)
    if summaries is None:
        summaries = load_monitor_summaries(db, endpoint_ids=[endpoint.id for endpoint in endpoints])
    manual_connection = len(endpoints) == 1
    endpoint_errors = [
        f"{endpoint.node.name if endpoint.node else endpoint.interface_name}: {str(json_object(endpoint.extras).get('last_error') or '').strip()}"
        for endpoint in endpoints
        if str(json_object(endpoint.extras).get("last_error") or "").strip()
    ]
    return schemas.ConnectionRead(
        id=connection.id,
        revision=gre_revision(connection),
        connection_ref=connection_ref(CONNECTION_TYPE_GRE, connection.id),
        protocol_type=CONNECTION_TYPE_GRE,
        protocol_label="GRE",
        name=connection.name,
        source=connection.source,
        managed=connection.managed,
        status=gre_connection_status(connection),
        endpoints=[connection_endpoint_read(endpoint, summaries) for endpoint in endpoints],
        warnings=(["此 GRE 连接仅管理当前节点，对端配置需要在外部设备上自行维护"] if manual_connection else []) + [
            "GRE 不加密，请勿直接承载敏感流量",
            "GRE 需要底层网络放行 GRE（协议/下一头部 47）；普通 IPv4 NAT 通常不可用，IPv6 需要端到端可达",
            "OpenWrt 节点创建 GRE 后需要把 GRE 地址接口加入合适的防火墙 zone，否则入向流量可能被防火墙拒绝",
        ] + endpoint_errors,
    )


def wireguard_connection_read(
    db: Session,
    interface: models.WireGuardInterface,
    summaries: MonitorSummaries | None = None,
    peers: dict[int, models.WireGuardInterface] | None = None,
) -> schemas.ConnectionRead:
    """将单端或互相关联的 WireGuard 配置映射到统一端点模型。"""

    targets = [("local", interface)]
    peer_id = next(
        (p.peer_interface_id for p in interface.peers if p.peer_interface_id and p.source == "managed-node"),
        None,
    )
    if peer_id is not None:
        peer = peers.get(peer_id) if peers is not None else db.get(models.WireGuardInterface, peer_id)
        if peer is not None:
            targets.append(("peer", peer))
    if summaries is None:
        summaries = load_monitor_summaries(db, interface_ids=[target.id for _, target in targets])
    endpoints = [
        schemas.ConnectionEndpointRead(
            id=target.id,
            endpoint_ref=connection_ref(CONNECTION_TYPE_WIREGUARD, target.id),
            node_id=target.node_id,
            node_name=target.node.name if target.node else None,
            role=role,
            interface_name=target.name,
            tunnel_ips=target.tunnel_ips or [],
            mtu=target.mtu,
            routes=target.primary_peer_allowed_ips,
            runtime_status=target.runtime_status,
            protocol_config={"listen_port": target.listen_port},
            monitor_summary=summaries.interfaces.get(target.id),
        )
        for role, target in targets
    ]
    return schemas.ConnectionRead(
        id=interface.id,
        connection_ref=connection_ref(CONNECTION_TYPE_WIREGUARD, interface.id),
        protocol_type=CONNECTION_TYPE_WIREGUARD,
        protocol_label="WireGuard",
        name=interface.name,
        source=interface.source,
        managed=interface.managed,
        status=interface.runtime_status,
        endpoints=endpoints,
    )
