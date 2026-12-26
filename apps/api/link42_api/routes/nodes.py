"""节点资料、令牌和离线退役。"""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, HTTPException
from link42_common.security import generate_token, hash_token
from link42_common.time import utc_now
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, selectinload

from .. import models, schemas
from ..agent_releases import controller_url_for_agent
from ..database import ensure_sqlite_transaction, get_db
from ..database_results import affected_rows
from ..interface_lifecycle import require_node_cleanup_finished
from ..monitoring import delete_link_monitors_where
from ..node_retirement import NodeRetirement, cancel_node_plans
from ..node_runtime import node_read_with_runtime_status, node_runtime_status
from ..node_tasks import lock_node
from ..revisions import RevisionHeader, check_revision, node_revision
from ..schemas.validation import PathId
from ..write_conflicts import flush_unique_or_conflict

router = APIRouter(tags=["节点"])
logger = logging.getLogger(__name__)


def _issued_credentials(db: Session, node: models.Node, token: str) -> schemas.NodeCreateResult:
    """与签发令牌使用同一事务，浏览器不必用缓存的全局地址拼接安装命令。"""

    return schemas.NodeCreateResult(
        node=node_read_with_runtime_status(node),
        agent_token=token,
        effective_controller_url=controller_url_for_agent(db, node) or None,
    )


@router.post("/api/nodes", response_model=schemas.NodeCreateResult)
def create_node(payload: schemas.NodeCreate, db: Session = Depends(get_db)) -> schemas.NodeCreateResult:
    """创建节点，并返回仅展示一次的 Agent token。"""
    existing = db.scalar(select(models.Node).where(models.Node.name == payload.name))
    if existing:
        raise HTTPException(status_code=409, detail="node name already exists")

    token = generate_token("l42agent")
    node = models.Node(
        name=payload.name,
        hostname=payload.hostname,
        region=(payload.region or "").strip() or None,
        management_ip=payload.management_ip,
        public_ip=payload.public_ip,
        endpoint_ips=payload.endpoint_ips,
        topology_endpoint=(payload.topology_endpoint or "").strip() or (payload.endpoint_ips[0] if payload.endpoint_ips else None),
        github_proxy_url=payload.github_proxy_url,
        agent_controller_url=payload.agent_controller_url,
        status="offline",
        agent_token_hash=hash_token(token),
    )
    node.internal_ipv4s = payload.internal_ipv4s
    db.add(node)
    flush_unique_or_conflict(db, "node name already exists")
    result = _issued_credentials(db, node, token)
    db.commit()
    logger.info("创建节点 node_id=%s name=%s region=%s", result.node.id, result.node.name, result.node.region)
    return result


@router.patch("/api/nodes/{node_id}", response_model=schemas.NodeRead)
def update_node(
    node_id: PathId,
    payload: schemas.NodeUpdate,
    db: Session = Depends(get_db),
    revision: RevisionHeader = None,
) -> schemas.NodeRead:
    """修改节点基础信息和入口地址。"""

    node = lock_node(db, node_id)
    if revision is not None:
        check_revision(revision, node_revision(node))
    values = payload.model_dump(exclude_unset=True)
    if "region" in values:
        values["region"] = values["region"] or None
    if "topology_endpoint" in values and not values["topology_endpoint"]:
        endpoints = values.get("endpoint_ips", node.endpoint_ips) or []
        values["topology_endpoint"] = endpoints[0] if endpoints else None
    for key, value in values.items():
        setattr(node, key, value)
    flush_unique_or_conflict(db, "node name already exists")
    result = node_read_with_runtime_status(node)
    db.commit()
    logger.info("更新节点 node_id=%s name=%s region=%s endpoint_count=%d",
                result.id, result.name, result.region, len(result.endpoint_ips))
    return result


@router.get("/api/nodes", response_model=list[schemas.NodeRead])
def list_nodes(db: Session = Depends(get_db)) -> list[schemas.NodeRead]:
    """列出所有节点。"""

    nodes = list(db.scalars(
        select(models.Node).options(selectinload(models.Node.ipv4_addresses)).order_by(models.Node.id)
    ))
    now = utc_now()
    return [node_read_with_runtime_status(node, now=now) for node in nodes]


@router.get("/api/nodes/{node_id}", response_model=schemas.NodeRead)
def get_node(node_id: PathId, db: Session = Depends(get_db)) -> schemas.NodeRead:
    """读取单个节点详情。"""

    node = db.get(models.Node, node_id)
    if node is None:
        raise HTTPException(status_code=404, detail="node not found")
    return node_read_with_runtime_status(node)


def _retirement_node(db: Session, node_id: int, *, writing: bool = False) -> models.Node:
    query = select(models.Node).where(models.Node.id == node_id).execution_options(populate_existing=True)
    if writing:
        ensure_sqlite_transaction(db, immediate=True)
        query = query.with_for_update()
    node = db.scalar(query)
    if node is None:
        raise HTTPException(status_code=404, detail="node not found")
    if node_runtime_status(node) != "offline":
        raise HTTPException(status_code=409, detail="only offline nodes can be retired")
    return node


@router.get("/api/nodes/{node_id}/retirement")
def preview_node_retirement(node_id: PathId, db: Session = Depends(get_db)) -> schemas.NodeRetirementPreview:
    """列出退役会移除的配置、未完成任务和将转为单端管理的对端。"""

    return NodeRetirement(db, _retirement_node(db, node_id)).preview


@router.post("/api/nodes/{node_id}/retirement")
def retire_node(
    node_id: PathId, confirmation: schemas.NodeRetirementConfirmation, db: Session = Depends(get_db),
) -> dict[str, str]:
    """退役永久离线的节点，放弃本端任务且不修改其他设备上的配置。"""

    try:
        node = _retirement_node(db, node_id, writing=True)
        retirement = NodeRetirement(db, node)
        if confirmation.name != node.name or confirmation.revision != retirement.preview.revision:
            raise HTTPException(status_code=409, detail="node retirement preview changed")
        retirement.detach(db)
        return _remove_node_records(node, db, retiring=True)
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="node retirement preview changed") from exc
    except HTTPException:
        db.rollback()
        raise


@router.delete("/api/nodes/{node_id}")
def delete_node(
    node_id: PathId, db: Session = Depends(get_db), revision: RevisionHeader = None,
) -> dict[str, str]:
    """删除空节点及其历史数据；仍参与连接的节点必须先清空连接。"""

    node = lock_node(db, node_id) if revision is not None else db.get(models.Node, node_id)
    if node is None:
        raise HTTPException(status_code=404, detail="node not found")
    if revision is not None:
        check_revision(revision, node_revision(node))
    wireguard_interface = db.scalar(
        select(models.WireGuardInterface).where(models.WireGuardInterface.node_id == node_id).limit(1)
    )
    connection_endpoint = db.scalar(
        select(models.ConnectionEndpoint).where(models.ConnectionEndpoint.node_id == node_id).limit(1)
    )
    peer_reference = db.scalar(
        select(models.WireGuardPeer).where(models.WireGuardPeer.peer_node_id == node_id).limit(1)
    )
    if wireguard_interface is not None or connection_endpoint is not None or peer_reference is not None:
        raise HTTPException(status_code=409, detail="node has connections")
    return _remove_node_records(node, db)


def _remove_node_records(node: models.Node, db: Session, *, retiring: bool = False) -> dict[str, str]:
    node_id = node.id
    node_name = node.name
    token_hash = node.agent_token_hash

    delete_link_monitors_where(db, models.LinkMonitor.node_id == node_id)
    db.execute(
        delete(models.LookingGlassQuery).where(models.LookingGlassQuery.node_id == node_id),
        execution_options={"synchronize_session": False},
    )
    # 首次写入后再核对队列，此时 SQLite 已串行化本事务和并发的入队请求。
    if not retiring:
        try:
            require_node_cleanup_finished(db, node_id)
        except HTTPException:
            db.rollback()
            raise
        cancel_node_plans(db, node_id, [])
    for model, owner in (
        (models.NodeIPv4Address, models.NodeIPv4Address.node_id),
        (models.ImportCandidate, models.ImportCandidate.node_id),
        (models.PortInventoryEntry, models.PortInventoryEntry.node_id),
        (models.PortInventorySetting, models.PortInventorySetting.node_id),
        (models.ConnectionCleanup, models.ConnectionCleanup.node_id),
        (models.AgentTask, models.AgentTask.node_id),
    ):
        db.execute(
            delete(model).where(owner == node_id),
            execution_options={"synchronize_session": False},
        )
    # 不使用 ORM 的 delete-orphan 级联：检查完成后新建的配置不能被
    # 悄悄级联删除。让数据库外键在最终 DELETE 时拒绝仍有关联的节点。
    try:
        # 把“仍无连接”的条件放进最终 DELETE，避免旧数据库缺少外键时，
        # 检查之后新建的连接被错误删除。该条件也与启用外键的数据库一致。
        deleted = db.execute(
            delete(models.Node).where(
                models.Node.id == node_id,
                models.Node.agent_token_hash == token_hash,
                ~select(models.WireGuardInterface.id)
                .where(models.WireGuardInterface.node_id == node_id)
                .exists(),
                ~select(models.ConnectionEndpoint.id)
                .where(models.ConnectionEndpoint.node_id == node_id)
                .exists(),
                ~select(models.WireGuardPeer.id)
                .where(models.WireGuardPeer.peer_node_id == node_id)
                .exists(),
            )
        )
        if affected_rows(deleted) != 1:
            current_hash = db.scalar(select(models.Node.agent_token_hash).where(models.Node.id == node_id))
            db.rollback()
            if current_hash != token_hash:
                raise HTTPException(status_code=409, detail="node identity changed")
            raise HTTPException(status_code=409, detail="node has connections")
        db.commit()
    except IntegrityError as exc:
        # 前面的关联检查与最终删除之间可能有其他请求创建连接；外键约束
        # 会拒绝删除节点，统一转成可重试的业务冲突而不是 500。
        db.rollback()
        raise HTTPException(status_code=409, detail="node has connections") from exc
    logger.info("%s节点 node_id=%s name=%s", "离线退役" if retiring else "删除", node_id, node_name)
    return {"status": "deleted"}


@router.post("/api/nodes/{node_id}/rotate-agent-token", response_model=schemas.NodeCreateResult)
def rotate_agent_token(
    node_id: PathId, db: Session = Depends(get_db), revision: RevisionHeader = None,
) -> schemas.NodeCreateResult:
    """轮换节点 Agent token，旧 token 会立即失效。"""
    node = lock_node(db, node_id)
    if revision is not None:
        check_revision(revision, node_revision(node))
    token = generate_token("l42agent")
    node.agent_token_hash = hash_token(token)
    db.flush()
    result = _issued_credentials(db, node, token)
    db.commit()
    logger.warning("轮换节点 Agent token node_id=%s name=%s", result.node.id, result.node.name)
    return result
