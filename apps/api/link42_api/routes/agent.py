"""协议 v1 的节点认证、注册、心跳、任务和链路监测上报。"""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, HTTPException
from link42_common.agent_protocol import (
    AGENT_TASK_BATCH_LIMIT,
    validate_agent_result_json,
)
from link42_common.connection_types import WIREGUARD_TASKS
from link42_common.diagnostics import summarize_task_result
from link42_common.time import utc_now
from sqlalchemy import update
from sqlalchemy.orm import Session

from .. import models, schemas
from ..database import get_db
from ..database_results import affected_rows
from ..import_candidates import merge_import_scan
from ..looking_glass_permissions import cancel_unauthorized_queries
from ..monitoring import claim_due_monitors, record_monitor_results
from ..node_runtime import (
    agent_satisfies_task,
    is_node_online,
    json_object,
    lock_authenticated_agent,
    lock_poll_node,
    record_agent_metadata,
    require_poll_identity,
    touch_node_heartbeat,
)
from ..schemas.validation import PathId
from ..task_lifecycle import (
    apply_task_outcome,
    expire_overdue_pending_agent_tasks,
    expire_stale_running_agent_tasks,
    expire_task_if_overdue,
    fail_active_task,
    normalize_agent_task_report,
)
from ..task_queue import claim_ready_tasks, prefetch_task_candidates
from ..task_summary import summarize_agent_task

router = APIRouter(tags=["Agent"])
logger = logging.getLogger(__name__)


AGENT_TASK_POLL_BATCH_SIZE = AGENT_TASK_BATCH_LIMIT
AGENT_TASK_POLL_SCAN_LIMIT = 50


@router.post("/api/agent/register")
def agent_register(payload: schemas.AgentRegisterRequest, db: Session = Depends(get_db)) -> dict[str, str]:
    """Agent 首次注册或重新注册节点信息。"""
    node = lock_authenticated_agent(db, payload.node_id, payload.token)
    previous_status = node.status
    previous_version = node.agent_version
    previous_capabilities = sorted(node.agent_capabilities or [])
    node.hostname = payload.hostname or node.hostname
    node.management_ip = payload.management_ip or node.management_ip
    node.public_ip = payload.public_ip or node.public_ip
    record_agent_metadata(db, node, payload)
    touch_node_heartbeat(node)
    db.commit()
    current_capabilities = sorted(node.agent_capabilities or [])
    if previous_status != "online" or previous_version != node.agent_version or previous_capabilities != current_capabilities:
        logger.info(
            "Agent 注册 node_id=%s hostname=%s version=%s protocol=%s service=%s capabilities=%s",
            node.id,
            node.hostname,
            node.agent_version,
            node.agent_protocol_version,
            json_object(node.agent_platform).get("service_manager"),
            current_capabilities,
        )
    else:
        logger.debug("Agent 注册刷新 node_id=%s hostname=%s version=%s", node.id, node.hostname, node.agent_version)
    return {"status": "registered"}


@router.post("/api/agent/heartbeat")
def agent_heartbeat(payload: schemas.AgentHeartbeatRequest, db: Session = Depends(get_db)) -> dict[str, str]:
    """Agent 心跳，用于更新节点在线状态。"""
    node = lock_authenticated_agent(db, payload.node_id, payload.token)
    was_online = is_node_online(node)
    previous_seen = node.last_seen_at
    record_agent_metadata(db, node, payload)
    now = touch_node_heartbeat(node)
    db.commit()
    if not was_online:
        gap_seconds = (now - previous_seen).total_seconds() if previous_seen else None
        logger.info(
            "Agent 心跳恢复在线 node_id=%s hostname=%s version=%s gap_seconds=%s",
            node.id,
            node.hostname,
            node.agent_version,
            round(gap_seconds, 3) if gap_seconds is not None else None,
        )
    else:
        logger.debug("Agent 心跳 node_id=%s version=%s", node.id, node.agent_version)
    return {"status": "ok"}


@router.post("/api/agent/tasks/poll", response_model=schemas.AgentPollResponse)
def agent_poll(payload: schemas.AgentPollRequest, db: Session = Depends(get_db)) -> schemas.AgentPollResponse:
    """Agent 轮询待执行任务，并把任务标记为 running。"""
    token_hash, has_pending = require_poll_identity(db, payload.node_id, payload.token)
    candidates = (
        prefetch_task_candidates(db, payload.node_id, AGENT_TASK_POLL_SCAN_LIMIT) if has_pending else iter(())
    )
    node, has_running, has_deadlines = lock_poll_node(db, payload.node_id, token_hash)
    record_agent_metadata(db, node, payload)
    now = utc_now()
    expired_count = expire_stale_running_agent_tasks(db, node_id=node.id, now=now) if has_running else 0
    expired_pending_count = expire_overdue_pending_agent_tasks(db, node_id=node.id, now=now) if has_deadlines else 0
    tasks = claim_ready_tasks(
        db, node, now, agent_satisfies_task,
        candidates=candidates, has_running=has_running, batch_size=AGENT_TASK_POLL_BATCH_SIZE,
    )
    # 提交后 ORM 对象会过期；在同一事务中固定本轮领取的正文和日志摘要。
    response = schemas.AgentPollResponse(tasks=[
        schemas.AgentTaskRead(id=task.id, type=task.type, payload=task.payload) for task in tasks
    ])
    summaries = [summarize_agent_task(task) for task in tasks]
    db.commit()
    if tasks:
        logger.info(
            "Agent 拉取任务 node_id=%s count=%d expired_running=%d expired_pending=%d tasks=%s",
            payload.node_id,
            len(tasks),
            expired_count,
            expired_pending_count,
            summaries,
        )
    elif expired_count or expired_pending_count:
        logger.info(
            "Agent 本轮未拉取新任务 node_id=%s expired_running=%d expired_pending=%d",
            payload.node_id,
            expired_count,
            expired_pending_count,
        )
    else:
        logger.debug("Agent 本轮无任务 node_id=%s", payload.node_id)
    return response


@router.post("/api/agent/tasks/{task_id}/result")
def agent_task_result(
    task_id: PathId,
    payload: schemas.AgentTaskResultRequest,
    db: Session = Depends(get_db),
) -> dict[str, str]:
    """Agent 上报任务执行结果，并更新相关 Change Plan 状态。"""
    lock_authenticated_agent(db, payload.node_id, payload.token)
    task = db.get(models.AgentTask, task_id, populate_existing=True)
    if task is None or task.node_id != payload.node_id:
        raise HTTPException(status_code=404, detail="task not found")
    try:
        validate_agent_result_json(payload.result)
    except ValueError as exc:
        # 结果已经无法被安全持久化；若任务仍在执行，立即收敛为失败，
        # 否则 Agent 会因持续重试同一无效结果而让任务长期保持 running。
        if task.status == "running":
            fail_active_task(db, task, utc_now(), {"error": str(exc)}, expected_status="running")
            db.commit()
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    # 旧库可能保存合法 JSON 数组/字符串作为任务 payload。结果上报仍应
    # 幂等完成并返回稳定错误，而不是在业务分支中因 `.get()`/`.items()` 触发 500。
    if task.payload is not None and not isinstance(task.payload, dict):
        logger.warning("Agent 任务 payload 类型异常 task_id=%s type=%s", task.id, type(task.payload).__name__)
    reported_status, reported_result = normalize_agent_task_report(task, payload.status, payload.result)
    # 任务只能由实际领取它的 Agent 完成；过期任务的迟到结果不能覆盖
    # 主控已经记录的失败状态。相同终态的重试保持幂等，避免网络重传造成 409。
    if task.status != "running":
        if task.status == reported_status and task.status in {"succeeded", "failed", "cancelled"}:
            return {"status": "recorded"}
        raise HTTPException(status_code=409, detail=f"task is not running: {task.status}")

    now = utc_now()
    if task.queue == "query" and cancel_unauthorized_queries(db, {task.id}, now):
        db.commit()
        raise HTTPException(status_code=409, detail="query authorization expired")
    if expire_task_if_overdue(db, task, now):
        # 任务仍为 running 时首次到达的迟到报告已收敛为超时。确认收件，
        # 防止旧 Agent 反复重放同一结果，绝不执行成功回调。
        db.commit()
        return {"status": "recorded"}
    recorded = db.execute(
        update(models.AgentTask)
        .where(
            models.AgentTask.id == task.id,
            models.AgentTask.node_id == payload.node_id,
            models.AgentTask.status == "running",
        )
        .values(status=reported_status, result=reported_result, finished_at=now)
        .execution_options(synchronize_session="fetch")
    )
    if affected_rows(recorded) != 1:
        # 并发重传只能有一次写入和一次业务副作用；其余请求读取已提交终态。
        db.refresh(task)
        if task.status == reported_status:
            return {"status": "recorded"}
        raise HTTPException(status_code=409, detail=f"task is not running: {task.status}")
    log_message = "Agent 上报任务结果 task=%s result=%s"
    log_args = (summarize_agent_task(task), summarize_task_result(reported_result))
    if reported_status == "succeeded":
        logger.info(log_message, *log_args)
    else:
        logger.warning(log_message, *log_args)

    # import_scan 的结果由 Agent 返回候选配置，API 在这里转存为 ImportCandidate。
    if task.type == WIREGUARD_TASKS.import_scan and reported_status == "succeeded":
        partial = merge_import_scan(db, payload.node_id, reported_result, scan=task)
        if partial and reported_result.get("partial") is not True:
            task.result = {**reported_result, "partial": True}

    apply_task_outcome(db, task)
    db.commit()
    return {"status": "recorded"}


@router.post("/api/agent/link-monitors/poll", response_model=schemas.AgentLinkMonitorPollResponse)
def agent_link_monitor_poll(
    payload: schemas.AgentPollRequest,
    db: Session = Depends(get_db),
) -> schemas.AgentLinkMonitorPollResponse:
    """Agent 拉取当前到期的链路监测目标。"""

    node = lock_authenticated_agent(db, payload.node_id, payload.token)
    record_agent_metadata(db, node, payload)
    now = utc_now()
    touch_node_heartbeat(node, now)
    monitors = claim_due_monitors(db, payload.node_id, now)
    db.commit()
    if monitors:
        logger.info(
            "Agent 拉取链路监测目标 node_id=%s count=%d monitor_ids=%s",
            payload.node_id,
            len(monitors),
            [monitor.id for monitor in monitors],
        )
    else:
        logger.debug("Agent 本轮无链路监测目标 node_id=%s", payload.node_id)
    return schemas.AgentLinkMonitorPollResponse(monitors=monitors)


@router.post("/api/agent/link-monitors/result")
def agent_link_monitor_result(
    payload: schemas.AgentLinkMonitorResultRequest,
    db: Session = Depends(get_db),
) -> dict[str, str]:
    """Agent 上报链路监测结果。"""

    lock_authenticated_agent(db, payload.node_id, payload.token)
    recorded_count, failed_count = record_monitor_results(db, payload.node_id, payload.results, utc_now())
    db.commit()
    if failed_count:
        logger.warning(
            "链路监测结果已记录 node_id=%s count=%d failed=%d",
            payload.node_id,
            recorded_count,
            failed_count,
        )
    else:
        logger.info("链路监测结果已记录 node_id=%s count=%d failed=0", payload.node_id, recorded_count)
    return {"status": "recorded"}
