"""第三方授权与查询生命周期共用同一组边界。"""

from __future__ import annotations

from datetime import datetime

from fastapi import HTTPException
from link42_common.connection_types import TASK_REQUIREMENTS
from link42_common.time import utc_now
from sqlalchemy import and_, select, tuple_, update
from sqlalchemy.orm import Session

from . import models
from .api_errors import api_error
from .database import ensure_sqlite_transaction

LOOKING_GLASS_NODE_READ_SCOPE = "looking_glass.nodes.read"
LOOKING_GLASS_BIRD_ROUTE_SCOPE = "looking_glass.bird.route"
_ACTIVE_QUERIES = ("queued", "running")
_ACTIVE_TASKS = ("pending", "running")
_QUERY_ACTIONS = {
    action.removeprefix("looking_glass."): action
    for action in TASK_REQUIREMENTS if action and action.startswith("looking_glass.")
}


def bound_query_task(query: models.LookingGlassQuery) -> models.AgentTask | None:
    """旧库可能保留失效的任务编号。引用必须与授权查询属于同一节点、队列和动作。"""

    task = query.agent_task
    if (
        task is None or query.agent_task_id != task.id or query.node_id != task.node_id
        or task.queue != "query" or _QUERY_ACTIONS.get(query.operation) != task.type
    ):
        return None
    return task


def key_active(key: models.IntegrationApiKey | None, now: datetime) -> bool:
    return (
        key is not None
        and key.enabled
        and key.revoked_at is None
        and (key.expires_at is None or key.expires_at > now)
    )


def permits_queries(key: models.IntegrationApiKey | None, now: datetime) -> bool:
    return (
        key is not None
        and key_active(key, now)
        and isinstance(key.scopes, list)
        and LOOKING_GLASS_BIRD_ROUTE_SCOPE in key.scopes
    )


def lock_token(db: Session, token_id: int) -> models.IntegrationApiKey:
    """管理员更改密钥的同时串行处理排队中的请求。"""

    ensure_sqlite_transaction(db, immediate=True)
    key = db.get(models.IntegrationApiKey, token_id, with_for_update=True, populate_existing=True)
    if key is None:
        raise HTTPException(status_code=404, detail="token not found")
    return key


def authorize_query(db: Session, snapshot: models.IntegrationApiKey) -> models.IntegrationApiKey:
    """校验请求刚进入系统时的凭据仍然有效，防止轮换后旧请求继承新密钥权限。"""

    token_id, token_hash = snapshot.id, snapshot.token_hash
    ensure_sqlite_transaction(db, immediate=True)
    key = db.get(models.IntegrationApiKey, token_id, with_for_update=True, populate_existing=True)
    now = utc_now()
    if key is None or key.token_hash != token_hash or not key_active(key, now):
        raise api_error(401, "invalid_api_key", "API Token 无效或已过期")
    if not permits_queries(key, now):
        raise api_error(403, "permission_denied", "API Token 缺少访问权限")
    return key


def _cancel(db: Session, now: datetime, *, token_id: int | None = None, task_ids: set[int] | None = None) -> None:
    """只取消真实关联的查询任务，禁止跨节点关联或错误引用影响控制任务。"""

    task, query = models.AgentTask, models.LookingGlassQuery
    if token_id is not None:
        owned = query.api_key_id == token_id
        matches = tuple_(task.node_id, task.id, task.type).in_(
            select(query.node_id, query.agent_task_id, "looking_glass." + query.operation)
            .where(owned, query.operation.in_(_QUERY_ACTIONS.keys()))
        )
    elif task_ids:
        matches = task.id.in_(task_ids)
        owned = tuple_(query.node_id, query.agent_task_id).in_(
            select(task.node_id, task.id).where(matches, task.queue == "query")
        )
    else:
        return
    code, message = "permission_revoked", "查询授权已失效"
    db.execute(
        update(task)
        .where(matches, task.queue == "query", task.status.in_(_ACTIVE_TASKS))
        .values(status="cancelled", result={"error_code": code, "error": message}, finished_at=now)
        .execution_options(synchronize_session="fetch")
    )
    db.execute(
        update(query)
        .where(owned, query.status.in_(_ACTIVE_QUERIES))
        .values(status="cancelled", error_code=code, error_message=message, finished_at=now)
        .execution_options(synchronize_session="fetch")
    )


def cancel_token_queries(db: Session, token_id: int) -> None:
    """撤销、换密钥或删除前，释放其查询占用的队列。"""

    _cancel(db, utc_now(), token_id=token_id)


def cancel_unauthorized_queries(db: Session, task_ids: set[int], now: datetime) -> bool:
    """在领取及回报前批量复核授权，也处理旧库中查询已被删除的孤儿任务。"""

    if not task_ids:
        return False
    task, query, key = models.AgentTask, models.LookingGlassQuery, models.IntegrationApiKey
    rows = db.execute(
        select(task.id, key)
        .outerjoin(query, and_(
            query.agent_task_id == task.id, query.node_id == task.node_id, query.status.in_(_ACTIVE_QUERIES),
            tuple_(query.operation, task.type).in_(list(_QUERY_ACTIONS.items())),
        ))
        .outerjoin(key, key.id == query.api_key_id)
        .where(task.id.in_(task_ids), task.queue == "query", task.status.in_(_ACTIVE_TASKS))
        .execution_options(populate_existing=True)
    )
    invalid = {task_id for task_id, grant in rows if not permits_queries(grant, now)}
    if invalid:
        _cancel(db, now, task_ids=invalid)
    return bool(invalid)
