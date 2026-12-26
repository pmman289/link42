"""对同一节点串行检查容量、复用记录并创建查询。"""

from __future__ import annotations

import logging
from datetime import timedelta
from typing import Any

from fastapi import Response
from link42_common.time import utc_now
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from . import models, schemas
from .api_errors import LOOKING_GLASS_API_PREFIX, api_error
from .database import transaction_savepoint
from .looking_glass_permissions import authorize_query
from .looking_glass_queries import (
    find_reusable_query,
    refresh_looking_glass_query_from_task,
    set_query_headers,
)
from .looking_glass_views import (
    looking_glass_query_public_id,
    looking_glass_query_read,
    looking_glass_request_fingerprint,
    parse_node_ref,
)
from .node_runtime import is_node_online
from .task_lifecycle import (
    expire_overdue_pending_agent_tasks,
    expire_stale_running_agent_tasks,
)

logger = logging.getLogger(__name__)


LOOKING_GLASS_QUERY_QUEUE_LIMIT = 20
LOOKING_GLASS_QUEUE_TIMEOUT = timedelta(seconds=30)
LOOKING_GLASS_COMMAND_TIMEOUT_SECONDS = 15
LOOKING_GLASS_TOTAL_DEADLINE = timedelta(seconds=60)
LOOKING_GLASS_RESULT_RETENTION = timedelta(minutes=10)
LOOKING_GLASS_CACHE_WINDOW = timedelta(seconds=5)
LOOKING_GLASS_OUTPUT_LIMIT_BYTES = 256 * 1024


def create_looking_glass_query_task(
    node_ref_value: str,
    response: Response,
    api_key: models.IntegrationApiKey,
    db: Session,
    operation: str,
    task_type: str,
    task_payload: dict[str, Any],
    request_payload: dict[str, Any],
    fingerprint_value: str,
    required_capability: str,
    capability_error_message: str,
) -> schemas.LookingGlassQueryRead:
    """创建 Looking Glass 异步查询任务，并返回可轮询的 query_id。"""

    node_id = parse_node_ref(node_ref_value)
    # 先核对提交请求的令牌，再锁定目标节点。并发请求不能同时占用最后一个空位。
    api_key = authorize_query(db, api_key)
    node = db.get(models.Node, node_id, with_for_update=True, populate_existing=True)
    if node is None:
        raise api_error(404, "node_not_found", "节点不存在")
    now = utc_now()
    if not is_node_online(node, now=now):
        raise api_error(409, "node_offline", "节点当前离线，无法执行查询")
    if required_capability not in set(node.agent_capabilities or []):
        raise api_error(409, "capability_missing", capability_error_message)
    fingerprint = looking_glass_request_fingerprint(api_key.id, node_id, operation, fingerprint_value)
    reusable_query = find_reusable_query(db, api_key.id, node_id, fingerprint, now, LOOKING_GLASS_CACHE_WINDOW)
    if reusable_query is not None:
        refresh_looking_glass_query_from_task(reusable_query, now=now)
        if reusable_query.status in {"queued", "running"} or (
            reusable_query.status == "succeeded"
            and reusable_query.created_at >= now - LOOKING_GLASS_CACHE_WINDOW
        ):
            set_query_headers(response, LOOKING_GLASS_API_PREFIX, reusable_query.public_id)
            view = looking_glass_query_read(reusable_query)
            db.commit()
            return view
        db.flush()
    expire_overdue_pending_agent_tasks(db, node_id=node_id, now=now)
    expire_stale_running_agent_tasks(db, node_id=node_id, now=now)
    queued_count = db.scalar(
        select(func.count(models.AgentTask.id)).where(
            models.AgentTask.node_id == node_id,
            models.AgentTask.queue == "query",
            models.AgentTask.status.in_(["pending", "running"]),
        )
    )
    if int(queued_count or 0) >= LOOKING_GLASS_QUERY_QUEUE_LIMIT:
        raise api_error(429, "query_queue_full", "节点查询队列已满，请稍后重试")
    deadline_at = now + LOOKING_GLASS_TOTAL_DEADLINE
    task_deadline_at = now + LOOKING_GLASS_QUEUE_TIMEOUT
    expires_at = now + LOOKING_GLASS_RESULT_RETENTION
    task = models.AgentTask(
        node_id=node_id,
        type=task_type,
        queue="query",
        priority=50,
        payload={
            **task_payload,
            "command_timeout_seconds": LOOKING_GLASS_COMMAND_TIMEOUT_SECONDS,
            "output_limit_bytes": LOOKING_GLASS_OUTPUT_LIMIT_BYTES,
        },
        deadline_at=task_deadline_at,
    )
    query_record = models.LookingGlassQuery(
        public_id=looking_glass_query_public_id(),
        api_key_id=api_key.id,
        node_id=node_id,
        operation=operation,
        request=request_payload,
        request_fingerprint=fingerprint,
        status="queued",
        deadline_at=deadline_at,
        expires_at=expires_at,
    )
    try:
        # 查询记录的部分唯一索引负责跨进程仲裁相同请求；任务和查询必须在
        # 同一个 savepoint 中写入，避免唯一键冲突后留下孤儿 AgentTask。
        with transaction_savepoint(db):
            db.add(task)
            db.flush()
            query_record.agent_task_id = task.id
            db.add(query_record)
            db.flush()
    except IntegrityError:
        reusable_query = find_reusable_query(db, api_key.id, node_id, fingerprint, now, LOOKING_GLASS_CACHE_WINDOW)
        if reusable_query is None:
            raise
        refresh_looking_glass_query_from_task(reusable_query, now=now)
        set_query_headers(response, LOOKING_GLASS_API_PREFIX, reusable_query.public_id)
        view = looking_glass_query_read(reusable_query)
        db.commit()
        return view
    view = looking_glass_query_read(query_record)
    set_query_headers(response, LOOKING_GLASS_API_PREFIX, query_record.public_id)
    db.commit()
    logger.info(
        "创建 Looking Glass 查询 query_id=%s node_id=%s operation=%s",
        view.query_id,
        node_id,
        operation,
    )
    return view
