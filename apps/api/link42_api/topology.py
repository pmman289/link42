"""按双向引用与实际归属构造拓扑图。"""

from __future__ import annotations

from link42_common.connection_types import (
    CONNECTION_TYPE_GRE,
    CONNECTION_TYPE_WIREGUARD,
)
from link42_common.time import utc_now
from sqlalchemy import select
from sqlalchemy.orm import Session, load_only, selectinload

from . import models, schemas
from .connection_views import connection_ref
from .monitoring import load_monitor_summaries
from .node_runtime import json_object, node_runtime_status
from .wireguard_middleware import managed_link_middleware


def build_topology(db: Session) -> schemas.TopologyRead:
    """汇总节点与受管双向链路，供首页拓扑图渲染。"""

    nodes = list(db.scalars(select(models.Node).order_by(models.Node.id)))
    now = utc_now()

    interfaces = list(
        db.scalars(
            select(models.WireGuardInterface)
            .options(
                load_only(
                    models.WireGuardInterface.node_id, models.WireGuardInterface.name,
                    models.WireGuardInterface.runtime_status, models.WireGuardInterface.extras,
                ),
                selectinload(models.WireGuardInterface.peers).load_only(
                    models.WireGuardPeer.peer_interface_id, models.WireGuardPeer.source,
                ),
            )
            .where(models.WireGuardInterface.source == "managed-node")
            .order_by(models.WireGuardInterface.id)
        )
    )
    gre_connections = list(
        db.scalars(
            select(models.Connection)
            .options(
                selectinload(models.Connection.endpoints),
            )
            .where(models.Connection.protocol_type == CONNECTION_TYPE_GRE)
            .order_by(models.Connection.id)
        )
    )
    summaries = load_monitor_summaries(
        db, interface_ids=[interface.id for interface in interfaces],
        endpoint_ids=[ep.id for link in gre_connections if len(link.endpoints) == 2 for ep in link.endpoints],
    )
    interface_by_id = {interface.id: interface for interface in interfaces}
    edges: list[schemas.TopologyEdge] = []
    seen_pairs: set[tuple[int, int]] = set()
    for interface in interfaces:
        local_peer = next(
            (peer for peer in interface.peers if peer.peer_interface_id and peer.source == "managed-node"),
            None,
        )
        if local_peer is None or local_peer.peer_interface_id not in interface_by_id:
            continue
        peer_interface = interface_by_id[local_peer.peer_interface_id]
        peer_peer = next(
            (
                peer
                for peer in peer_interface.peers
                if peer.peer_interface_id == interface.id and peer.source == "managed-node"
            ),
            None,
        )
        if peer_peer is None:
            continue
        pair = (min(interface.id, peer_interface.id), max(interface.id, peer_interface.id))
        if pair in seen_pairs:
            continue
        seen_pairs.add(pair)
        middleware = managed_link_middleware(interface) or managed_link_middleware(peer_interface)
        edges.append(
            schemas.TopologyEdge(
                id=f"wg-{pair[0]}-{pair[1]}",
                connection_ref=connection_ref(CONNECTION_TYPE_WIREGUARD, interface.id),
                protocol_type=CONNECTION_TYPE_WIREGUARD,
                protocol_label="WireGuard",
                local_node_id=interface.node_id,
                peer_node_id=peer_interface.node_id,
                local_interface_id=interface.id,
                peer_interface_id=peer_interface.id,
                local_interface_name=interface.name,
                peer_interface_name=peer_interface.name,
                local_status=interface.runtime_status,
                peer_status=peer_interface.runtime_status,
                middleware_type=middleware.get("type") if middleware else None,
                local_monitor=summaries.interfaces.get(interface.id),
                peer_monitor=summaries.interfaces.get(peer_interface.id),
            )
        )

    for connection in gre_connections:
        endpoints = sorted(connection.endpoints, key=lambda endpoint: 0 if endpoint.role == "local" else 1)
        if len(endpoints) != 2:
            continue
        local_endpoint, peer_endpoint = endpoints
        edges.append(
            schemas.TopologyEdge(
                id=f"gre-{connection.id}",
                connection_ref=connection_ref(CONNECTION_TYPE_GRE, connection.id),
                protocol_type=CONNECTION_TYPE_GRE,
                protocol_label="GRE",
                local_node_id=local_endpoint.node_id,
                peer_node_id=peer_endpoint.node_id,
                local_interface_id=local_endpoint.id,
                peer_interface_id=peer_endpoint.id,
                local_interface_name=local_endpoint.interface_name,
                peer_interface_name=peer_endpoint.interface_name,
                local_status=local_endpoint.runtime_status,
                peer_status=peer_endpoint.runtime_status,
                middleware_type=None,
                local_monitor=summaries.endpoints.get(local_endpoint.id),
                peer_monitor=summaries.endpoints.get(peer_endpoint.id),
            )
        )

    return schemas.TopologyRead(
        nodes=[
            schemas.TopologyNode(
                id=node.id,
                name=node.name,
                status=node_runtime_status(node, now=now),
                hostname=node.hostname,
                region=node.region,
                endpoint_ips=node.endpoint_ips or [],
                topology_endpoint=node.topology_endpoint,
                agent_version=node.agent_version,
                agent_platform=json_object(node.agent_platform),
                topology_x=node.topology_x,
                topology_y=node.topology_y,
                topology_locked=bool(node.topology_locked),
            )
            for node in nodes
        ],
        edges=edges,
    )
