"""将 Agent 上报的本机升级结果与最后一次已领取的升级关联。"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from link42_common.diagnostics import scrub_text_for_log
from link42_common.time import utc_now
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from . import models
from .database import ensure_sqlite_transaction
from .database_results import affected_rows
from .task_lifecycle import apply_task_outcome, expire_task_if_overdue

# 任务完成只代表已经调度重启。没有回执时不能无限期阻塞这个节点的其他操作。
RESTART_CONFIRMATION_TIMEOUT = timedelta(minutes=10)
WAITING_FOR_RESTART = frozenset({"staged", "restarting", "succeeded"})


def _receipt_status(
    payload: dict[str, Any], receipt: object, previous_version: str | None, agent_version: str | None,
) -> str | None:
    """同版本重装必须匹配本次唯一标识。无回执的旧 Agent 仅凭实际切换到目标版本确认。"""

    target = payload.get("target_version")
    if not isinstance(target, str) or not target:
        return None
    if receipt is None:
        return "ok" if previous_version != target and agent_version == target else None
    upgrade_id = payload.get("upgrade_id")
    if not (
        isinstance(upgrade_id, str)
        and upgrade_id
        and isinstance(receipt, dict)
        and receipt.get("upgrade_id") == upgrade_id
        and receipt.get("target_version") == target
    ):
        return None
    status = receipt.get("status")
    if status == "healthy":
        return "ok" if agent_version == target else None
    if isinstance(status, str) and status in {"staged", "restarting", "rolled_back", "failed"}:
        return status
    return None


def observe_upgrade(
    db: Session, node: models.Node, agent_version: str | None = None, receipt: object = None,
) -> None:
    """只推进最新升级。已确认终态和迟到的旧回执都不能覆盖新一轮升级。"""

    if node.agent_update_status != "queued" and node.agent_update_status not in WAITING_FOR_RESTART:
        return
    ensure_sqlite_transaction(db, immediate=True)
    db.refresh(node, attribute_names=["agent_update_status", "agent_version"], with_for_update=True)
    if node.agent_update_status != "queued" and node.agent_update_status not in WAITING_FOR_RESTART:
        return
    task = db.scalar(
        select(models.AgentTask)
        .where(models.AgentTask.node_id == node.id, models.AgentTask.type == "agent.self_upgrade")
        .order_by(models.AgentTask.id.desc())
        .limit(1)
        .execution_options(populate_existing=True)
    )
    if task is None or task.status in {"failed", "cancelled"}:
        node.agent_update_status = "failed"
        node.agent_last_error = "未找到有效的 Agent 升级任务"
        return
    if task.status == "pending":
        node.agent_update_status = "queued"
        return
    now = utc_now()
    if expire_task_if_overdue(db, task, now):
        return
    payload = task.payload if isinstance(task.payload, dict) else {}
    status = _receipt_status(payload, receipt, node.agent_version, agent_version)
    if status in {"ok", "failed", "rolled_back"}:
        error = None
        if status != "ok":
            message = receipt.get("error") if isinstance(receipt, dict) else None
            error = scrub_text_for_log(message if isinstance(message, str) else "Agent 升级失败")
        if task.status == "running":
            # 重启可能发生在结果 POST 完成前。最终回执可以补齐丢失的确认，
            # 但不得重写已经终结的任务，或二次触发任务回调。
            terminal = "succeeded" if status == "ok" else "failed"
            result = {"status": status, "target_version": payload["target_version"]}
            if error:
                result["error"] = error
            recorded = db.execute(
                update(models.AgentTask)
                .where(
                    models.AgentTask.id == task.id,
                    models.AgentTask.node_id == node.id,
                    models.AgentTask.status == "running",
                )
                .values(status=terminal, result=result, finished_at=now)
                .execution_options(synchronize_session="fetch")
            )
            if affected_rows(recorded) != 1:
                return
            apply_task_outcome(db, task)
        node.agent_update_status = status
        node.agent_last_error = error
    elif task.finished_at is not None and now - task.finished_at >= RESTART_CONFIRMATION_TIMEOUT:
        node.agent_update_status = "failed"
        node.agent_last_error = "Agent 重启后未在规定时间内确认升级结果"
    elif status == "restarting" or (status == "staged" and node.agent_update_status != "restarting"):
        node.agent_update_status = status
