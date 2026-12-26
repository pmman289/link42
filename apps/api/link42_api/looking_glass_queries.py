"""Looking Glass 查询的复用、截止时间和对外状态。"""

from __future__ import annotations

from datetime import datetime, timedelta

from fastapi import Response
from link42_common.time import utc_now
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from . import models
from .looking_glass_permissions import bound_query_task


def find_reusable_query(
    db: Session, api_key_id: int, node_id: int, fingerprint: str, now: datetime, cache_window: timedelta,
) -> models.LookingGlassQuery | None:
    """正常命中和并发唯一键冲突走同一套复用检查。"""

    query = models.LookingGlassQuery
    return db.scalar(
        select(query)
        .where(
            query.api_key_id == api_key_id,
            query.node_id == node_id,
            query.request_fingerprint == fingerprint,
            or_(query.expires_at.is_(None), query.expires_at > now),
            or_(
                query.status.in_(["queued", "running"]),
                (query.status == "succeeded") & (query.created_at >= now - cache_window),
            ),
        )
        .order_by(query.id.desc())
        .limit(1)
    )


def set_query_headers(response: Response, prefix: str, query_id: str) -> None:
    """首发与复用的异步结果使用相同轮询位置。"""

    response.status_code = 202
    response.headers["Location"] = f"{prefix}/queries/{query_id}"
    response.headers["Retry-After"] = "1"


def _mark_query_timeout(query: models.LookingGlassQuery, now: datetime) -> None:
    query.status = "failed"
    query.error_code = "query_timeout"
    query.error_message = "查询执行超时" if query.started_at else "查询等待 Agent 执行超时"
    query.finished_at = now


def refresh_looking_glass_query_from_task(query: models.LookingGlassQuery, now: datetime | None = None) -> None:
    """只投影状态，不直接写任务。截止时间根据完成时刻判定，迟到结果不能重开已结束查询。"""

    now = now or utc_now()
    task = bound_query_task(query)
    if task is None and query.agent_task_id is not None:
        # 保护错误关联的原任务，阻止投影和缓存复用。保留数据库原始结果供管理员排查。
        query.status = "failed"
        query.error_code = "query_task_mismatch"
        query.error_message = "查询任务关联无效，请重新提交"
        query.finished_at = query.finished_at or now
        return
    if query.status not in {"queued", "running"}:
        return
    finished_at = task.finished_at if task is not None else None
    if task is not None:
        query.started_at = query.started_at or task.started_at
    if query.deadline_at and query.deadline_at <= (finished_at or now):
        _mark_query_timeout(query, now)
        return
    if task is None:
        return
    if task.status == "pending":
        if task.deadline_at and task.deadline_at <= now:
            _mark_query_timeout(query, now)
        else:
            query.status = "queued"
        return
    if task.status == "running":
        query.status = "running"
        return

    result = task.result if isinstance(task.result, dict) else {}
    query.finished_at = query.finished_at or finished_at or now
    if task.status == "succeeded":
        query.result = result
        if not result.get("error_code"):
            query.status = "succeeded"
            query.error_code = query.error_message = None
            return
    if result.get("error_code") == "query_timeout":
        _mark_query_timeout(query, query.finished_at)
        return
    query.status = "cancelled" if task.status == "cancelled" else "failed"
    query.error_code = str(result.get("error_code") or result.get("code") or query.status)[:80]
    query.error_message = str(result.get("error") or result.get("message") or "查询执行失败")[:500]
