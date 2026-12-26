"""离线退役只改主控记录。保留其他节点的单端配置、运行状态、监测和任务。"""

from __future__ import annotations

import hashlib
import json

from fastapi import HTTPException
from sqlalchemy import delete, or_, select, update
from sqlalchemy.orm import Session, joinedload, load_only, selectinload

from . import models, schemas
from .monitoring import delete_link_monitors_where


class NodeRetirement:
    """预览和执行从同一组关联记录计算，提交时在写事务内重新读取。"""

    def __init__(self, db: Session, node: models.Node):
        self.node_id = node.id
        wg = models.WireGuardInterface
        peer = models.WireGuardPeer
        ep = models.ConnectionEndpoint
        task = models.AgentTask
        interfaces = db.execute(
            select(wg.id, wg.name).where(wg.node_id == node.id).order_by(wg.id)
        ).all()
        self.interface_ids = [row.id for row in interfaces]
        # 老库的对端可能只填了两个外键之一。
        self.remote_peers = db.scalars(
            select(peer).where(
                peer.interface_id.not_in(self.interface_ids),
                or_(peer.peer_node_id == node.id, peer.peer_interface_id.in_(self.interface_ids)),
            ).options(
                load_only(peer.interface_id, peer.peer_interface_id, peer.peer_node_id, peer.source),
                joinedload(peer.interface).load_only(wg.node_id, wg.source, wg.extras),
            ).order_by(peer.id)
        ).all()
        self.connections = db.scalars(
            select(models.Connection)
            .where(models.Connection.id.in_(select(ep.connection_id).where(ep.node_id == node.id)))
            .options(selectinload(models.Connection.endpoints).load_only(
                ep.node_id, ep.connection_id, ep.interface_name, ep.tunnel_ips, ep.runtime_status, ep.protocol_config,
            ))
            .order_by(models.Connection.id)
        ).all()
        endpoints = [item for conn in self.connections for item in conn.endpoints]
        peer_ids = {item.interface.node_id for item in self.remote_peers}
        peer_ids.update(item.node_id for item in endpoints if item.node_id != node.id)
        names = db.scalars(
            select(models.Node.name).where(models.Node.id.in_(peer_ids)).order_by(models.Node.id)
        ).all()
        tasks = db.scalars(
            select(task.id).where(task.node_id == node.id, task.status.in_(["pending", "running"])).order_by(task.id)
        ).all()
        # SQLite 可以复用 ID。绑定节点身份、心跳和具体关联，避免旧确认误删同名新节点。
        snapshot = [
            node.id, node.name, node.agent_token_hash, node.last_seen_at, [tuple(row) for row in interfaces],
            [(p.id, p.interface_id, p.interface.node_id, p.peer_interface_id) for p in self.remote_peers],
            [(e.id, e.node_id, e.connection_id, e.interface_name) for e in endpoints], names, tasks,
        ]
        self.preview = schemas.NodeRetirementPreview(
            name=node.name, last_seen_at=node.last_seen_at,
            revision=hashlib.sha256(json.dumps(snapshot, default=str).encode()).hexdigest(),
            wireguard_count=len(interfaces), gre_count=len(self.connections),
            unfinished_tasks=len(tasks), peer_nodes=list(names),
        )

    def detach(self, db: Session) -> None:
        """先解除跨节点外键，再移除本端记录。不向任何 Agent 派发任务。"""

        node_id = self.node_id
        plan = models.ChangePlan
        db.execute(
            update(plan).where(
                plan.status.in_(["draft", "confirmed"]),
                or_(
                    plan.payload["task_payload"]["interface_id"].as_integer().in_(self.interface_ids),
                    plan.payload["task_payload"]["node_id"].as_integer() == node_id,
                    plan.id.in_(select(models.AgentTask.change_plan_id).where(models.AgentTask.node_id == node_id)),
                ),
            ).values(status="cancelled").execution_options(synchronize_session="fetch")
        )
        for peer in self.remote_peers:
            peer.peer_node_id = peer.peer_interface_id = None
            if peer.source == "managed-node":
                peer.source = "created"
            interface = peer.interface
            if interface.source == "managed-node":
                interface.source = "created"
                # 保留实际 Endpoint、密钥和配置实例标识，只解除双端管理。
                extras = interface.extras if isinstance(interface.extras, dict) else {}
                interface.extras = {k: v for k, v in extras.items() if k not in {"managed_endpoint", "middleware"}}

        empty_connections = []
        local_endpoints: list[int] = []
        for connection in self.connections:
            local = [item for item in connection.endpoints if item.node_id == node_id]
            other = [item for item in connection.endpoints if item.node_id != node_id]
            local_endpoints.extend(item.id for item in local)
            if not other:
                empty_connections.append(connection.id)
                continue
            if len(local) != 1 or len(other) != 1:
                raise HTTPException(status_code=409, detail="invalid retirement endpoints")
            survivor, removed = other[0], local[0]
            survivor.role = "local"
            survivor.protocol_config = {
                **(survivor.protocol_config or {}),
                "peer_interface_name": removed.interface_name, "peer_tunnel_ips": removed.tunnel_ips,
            }
            connection.source = "created"
            connection.name = f"{survivor.interface_name} -> {removed.interface_name}"
            connection.status = survivor.runtime_status
        db.flush()
        delete_link_monitors_where(db, or_(
            models.LinkMonitor.interface_id.in_(self.interface_ids),
            models.LinkMonitor.connection_endpoint_id.in_(local_endpoints),
        ))
        db.execute(delete(models.WireGuardPeer).where(models.WireGuardPeer.interface_id.in_(self.interface_ids)))
        db.execute(delete(models.WireGuardInterface).where(models.WireGuardInterface.id.in_(self.interface_ids)))
        db.execute(delete(models.ConnectionEndpoint).where(models.ConnectionEndpoint.id.in_(local_endpoints)))
        db.execute(delete(models.Connection).where(models.Connection.id.in_(empty_connections)))
