"""Agent 任务的依赖、超时、结果校验及部署计划聚合。"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta
from typing import Any

from link42_common.agent_protocol import AGENT_MUTATING_TASKS
from link42_common.connection_types import GRE_TASKS, WIREGUARD_TASKS
from link42_common.diagnostics import scrub_text_for_log, summarize_task_result
from link42_common.time import utc_now
from sqlalchemy import and_, or_, select, update
from sqlalchemy.orm import Session

from . import models
from .connection_state import apply_connection_result, wireguard_rename_confirmed
from .database_results import affected_rows
from .looking_glass_queries import refresh_looking_glass_query_from_task
from .task_identity import task_dependency_id

logger = logging.getLogger("link42.api.tasks")
# 保留长耗时安装、升级等任务的执行窗口。
AGENT_TASK_RUNNING_TIMEOUT = timedelta(hours=2)
# 旧库中异常依赖链不能无限遍历。
MAX_AGENT_TASK_DEPENDENCY_DEPTH = 64


def update_change_plan_task_status(db: Session, plan: models.ChangePlan) -> None:
    """聚合任务状态，避免为了检查状态而读取解密所有任务正文。"""

    if plan.status == "cancelled":
        return
    states = set(db.scalars(
        select(models.AgentTask.status).where(models.AgentTask.change_plan_id == plan.id)
    ))
    if states.intersection({"failed", "cancelled"}):
        plan.status = "failed"
    elif states == {"succeeded"}:
        plan.status = "succeeded"
    elif plan.status != "failed":
        plan.status = "confirmed"


def _update_node_task_status(db: Session, task: models.AgentTask) -> None:
    """安装、升级的结果和超时必须结束排队状态，迟到的旧任务不能覆盖新任务。"""

    payload = task.payload if isinstance(task.payload, dict) else {}
    upgrade = task.type == "agent.self_upgrade"
    if not upgrade and not (task.type == "middleware.install" and payload.get("plugin") == "mimic"):
        return
    later = select(models.AgentTask.payload).where(
        models.AgentTask.node_id == task.node_id,
        models.AgentTask.type == task.type,
        models.AgentTask.id > task.id,
    )
    if any(upgrade or (isinstance(item, dict) and item.get("plugin") == "mimic") for item in db.scalars(later)):
        return
    node = db.get(models.Node, task.node_id)
    if node is None:
        return
    result = task.result if isinstance(task.result, dict) else {}
    if upgrade:
        reported = result.get("status")
        if task.status != "succeeded":
            status = "rolled_back" if reported == "rolled_back" else "failed"
        elif reported == "restarting" or node.agent_update_status == "restarting":
            status = "restarting"
        elif reported in ("healthy", "ok") and node.agent_version == payload.get("target_version"):
            status = "ok"
        else:
            status = "staged"
        node.agent_update_status = status
        node.agent_last_error = None
        if status in {"failed", "rolled_back"}:
            error = result.get("error") or result.get("message")
            node.agent_last_error = scrub_text_for_log(error if isinstance(error, str) else "Agent 升级失败")
    elif task.status == "succeeded":
        platform = dict(node.agent_platform) if isinstance(node.agent_platform, dict) else {}
        if result.get("reboot_required"):
            node.middleware_install_status = "mimic_reboot_required"
            platform["mimic_reboot_required"] = True
        else:
            node.middleware_install_status = "mimic_ready"
            platform.pop("mimic_reboot_required", None)
        node.agent_platform = platform
    else:
        node.middleware_install_status = "mimic_failed"


def apply_task_outcome(db: Session, task: models.AgentTask) -> None:
    """成功上报、结果拒收、依赖失败和超时统一更新关联资源，提交由调用方负责。"""

    _update_node_task_status(db, task)
    apply_connection_result(db, task)
    if task.change_plan_id is not None:
        plan = db.get(models.ChangePlan, task.change_plan_id)
        if plan is not None:
            previous = plan.status
            update_change_plan_task_status(db, plan)
            if previous != plan.status:
                logger.info("部署计划状态变化 plan_id=%s previous=%s current=%s task_id=%s", plan.id, previous, plan.status, task.id)
    if task.queue == "query" or task.type.startswith("looking_glass."):
        query = db.scalar(select(models.LookingGlassQuery).where(
            models.LookingGlassQuery.agent_task_id == task.id,
            models.LookingGlassQuery.node_id == task.node_id,
        ))
        if query is not None:
            refresh_looking_glass_query_from_task(query, now=task.finished_at)


def fail_active_task(
    db: Session,
    task: models.AgentTask,
    now: datetime,
    result: dict[str, Any],
    *,
    expected_status: str,
    condition: Any = True,
) -> bool:
    """仅在条件更新成功后同步连接与计划，防止迟到的失败覆盖并发完成的任务。"""

    recorded = db.execute(
        update(models.AgentTask)
        .where(
            models.AgentTask.id == task.id,
            models.AgentTask.node_id == task.node_id,
            models.AgentTask.status == expected_status,
            condition,
        )
        .values(status="failed", finished_at=now, result=result)
        .execution_options(synchronize_session="fetch")
    )
    if affected_rows(recorded) != 1:
        return False
    apply_task_outcome(db, task)
    return True


def _expire_agent_tasks(
    db: Session, node_id: int | None, now: datetime, *, status: str, condition: Any,
) -> int:
    """回收同一类未完成任务，查询和实际写入都核对超时条件。"""

    query = select(models.AgentTask).where(models.AgentTask.status == status, condition)
    if node_id is not None:
        query = query.where(models.AgentTask.node_id == node_id)
    expired = 0
    for task in db.scalars(query.order_by(models.AgentTask.id)):
        result: dict[str, Any]
        if task.queue == "query":
            result = {"error_code": "query_timeout", "error": "query execution deadline expired"}
        elif status == "running":
            seconds = int(AGENT_TASK_RUNNING_TIMEOUT.total_seconds())
            result = {"error": f"agent task timed out after {seconds} seconds", "timeout_seconds": seconds}
        else:
            result = {
                "error_code": "task_timeout",
                "error": "task deadline expired before agent polling",
            }
        if fail_active_task(db, task, now, result, expected_status=status, condition=condition):
            expired += 1
    if expired:
        logger.warning("回收超时 Agent 任务 node_id=%s status=%s count=%d", node_id, status, expired)
    return expired


def _running_overdue(now: datetime):
    query_expired = and_(
        models.AgentTask.queue == "query",
        select(models.LookingGlassQuery.id).where(
            models.LookingGlassQuery.agent_task_id == models.AgentTask.id,
            models.LookingGlassQuery.node_id == models.AgentTask.node_id,
            models.LookingGlassQuery.deadline_at <= now,
        ).exists(),
    )
    cutoff = now - AGENT_TASK_RUNNING_TIMEOUT
    return or_(
        models.AgentTask.started_at <= cutoff,
        and_(models.AgentTask.started_at.is_(None), models.AgentTask.created_at <= cutoff),
        query_expired,
    )


def expire_task_if_overdue(db: Session, task: models.AgentTask, now: datetime) -> bool:
    """读取详情或接收结果时，独立检查这条任务的有效期，无需等待下一次轮询。"""

    if task.status == "running":
        start = task.started_at or task.created_at
        if task.queue != "query" and (not start or start > now - AGENT_TASK_RUNNING_TIMEOUT):
            return False
        condition = _running_overdue(now)
    elif task.status == "pending" and task.deadline_at and task.deadline_at <= now:
        condition = models.AgentTask.deadline_at <= now
    else:
        return False
    return bool(_expire_agent_tasks(
        db, task.node_id, now, status=task.status,
        condition=and_(models.AgentTask.id == task.id, condition),
    ))


def expire_stale_running_agent_tasks(
    db: Session, node_id: int | None = None, now: datetime | None = None,
) -> int:
    """回收 Agent 领取后长时间未上报结果的任务。"""

    now = now or utc_now()
    return _expire_agent_tasks(
        db, node_id, now, status="running", condition=_running_overdue(now),
    )


def expire_overdue_pending_agent_tasks(
    db: Session, node_id: int | None = None, now: datetime | None = None,
) -> int:
    """回收超过领取期限的待执行任务。"""

    now = now or utc_now()
    return _expire_agent_tasks(db, node_id, now, status="pending", condition=models.AgentTask.deadline_at <= now)


def is_task_ready_for_poll(db: Session, task: models.AgentTask, now: datetime) -> bool:
    """判断 pending 任务的依赖是否已满足；依赖失败时同步标记失败。"""

    def fail_dependency(result: dict[str, Any]) -> bool:
        """持久化依赖失败，并立即同步部署计划聚合状态。"""

        fail_active_task(db, task, now, result, expected_status="pending")
        return False

    dependency_id = task_dependency_id(task)
    if dependency_id is None:
        if isinstance(task.payload, dict) and task.payload.get("depends_on_task_id") not in (None, ""):
            return fail_dependency({"error": "invalid dependency task id"})
        return True
    dependency = db.get(models.AgentTask, dependency_id)
    if dependency is None:
        result = {
            "error": f"dependency task {dependency_id} was not found",
            "dependency_task_id": dependency_id,
        }
        logger.warning("Agent 任务依赖不存在 task_id=%s dependency_task_id=%s", task.id, dependency_id)
        return fail_dependency(result)
    if dependency.node_id != task.node_id:
        result = {
            "error": f"dependency task {dependency_id} belongs to another node",
            "dependency_task_id": dependency_id,
        }
        logger.warning("Agent 任务依赖跨节点 task_id=%s dependency_task_id=%s", task.id, dependency_id)
        return fail_dependency(result)
    # 依赖来自内部任务编排，但旧库或手工修复可能留下环。沿链检查有限深度，
    # 发现环或异常深链立即失败，避免 Agent 永久看不到这些任务。
    seen = {task.id}
    cursor = dependency
    for _ in range(MAX_AGENT_TASK_DEPENDENCY_DEPTH):
        if cursor.id in seen:
            result = {
                "error": "agent task dependency cycle detected",
                "dependency_task_id": dependency_id,
            }
            logger.warning("Agent 任务依赖形成环 task_id=%s dependency_task_id=%s", task.id, dependency_id)
            return fail_dependency(result)
        seen.add(cursor.id)
        next_id = task_dependency_id(cursor)
        if next_id is None:
            break
        next_task = db.get(models.AgentTask, next_id)
        if next_task is None:
            result = {
                "error": f"dependency task {next_id} was not found",
                "dependency_task_id": dependency_id,
            }
            logger.warning("Agent 任务依赖链断裂 task_id=%s dependency_task_id=%s", task.id, dependency_id)
            return fail_dependency(result)
        cursor = next_task
        if cursor.node_id != task.node_id:
            result = {
                "error": f"dependency task {next_id} belongs to another node",
                "dependency_task_id": dependency_id,
            }
            logger.warning("Agent 任务依赖链跨节点 task_id=%s dependency_task_id=%s", task.id, dependency_id)
            return fail_dependency(result)
    else:
        result = {
            "error": "agent task dependency chain is too deep",
            "dependency_task_id": dependency_id,
        }
        logger.warning("Agent 任务依赖链过深 task_id=%s dependency_task_id=%s", task.id, dependency_id)
        return fail_dependency(result)
    # 停止任务只需等待前序部署结束；即使启动失败，也必须允许清理
    # 可能已部分创建的设备。普通 apply/start/delete 仍要求依赖成功。
    task_payload = task.payload if isinstance(task.payload, dict) else {}
    continue_after_failure = (
        task.type in {
            WIREGUARD_TASKS.stop,
            GRE_TASKS.stop,
            "middleware.udp2raw.stop",
            "middleware.mimic.stop",
            "middleware.udp2raw.delete",
            "middleware.mimic.delete",
        }
        and task_payload.get("continue_after_dependency_failure") is True
    )
    if dependency.status == "succeeded" or (
        continue_after_failure and dependency.status in {"failed", "cancelled"}
    ):
        # 改名进行中排入的停止操作需要等待改名结果，回退后应停止原来的接口。
        source = dependency.payload if isinstance(dependency.payload, dict) else {}
        if (
            task.type == WIREGUARD_TASKS.stop and dependency.type == WIREGUARD_TASKS.apply_config
            and dependency.status != "succeeded" and source.get("rename_with_rollback") is True
            and source.get("config_identity") and source["config_identity"] == task_payload.get("config_identity")
            and source.get("previous_interface_name")
        ):
            task.payload = {**task_payload, "interface_name": source["previous_interface_name"]}
        return True
    if dependency.status in {"failed", "cancelled"}:
        result = {
            "error": f"dependency task {dependency_id} ended with status {dependency.status}",
            "dependency_task_id": dependency_id,
            "dependency_status": dependency.status,
            "dependency_result": summarize_task_result(dependency.result),
        }
        logger.warning(
            "Agent 任务依赖失败 task_id=%s dependency_task_id=%s dependency_status=%s",
            task.id,
            dependency_id,
            dependency.status,
        )
        return fail_dependency(result)
    return False


def command_result_failed(result: object) -> bool:
    """判断 Agent 返回的命令结果是否明确失败。"""

    if not isinstance(result, dict) or "returncode" not in result:
        return False
    try:
        return int(result["returncode"]) != 0
    except (TypeError, ValueError):
        return False


def stop_task_result_failed(result: dict) -> bool:
    """兼容旧 Agent：stop 任务里 wg-quick/ifdown 失败时不应被视为成功。"""

    return command_result_failed(result.get("down")) or command_result_failed(result.get("stop"))


def normalize_agent_task_report(
    task: models.AgentTask,
    status: str,
    result: dict,
) -> tuple[str, dict]:
    """把旧 Agent 的部分宽松结果规整成真实业务状态。"""

    if status != "succeeded":
        return status, result
    if task.type in AGENT_MUTATING_TASKS and result.get("dry_run") is True:
        return "failed", {**result, "error_code": "dry_run", "error": "dry run did not apply changes"}
    if task.type == "agent.self_upgrade" and result.get("status") in ("failed", "rolled_back"):
        return "failed", result
    payload = task.payload if isinstance(task.payload, dict) else {}
    if (
        task.type == WIREGUARD_TASKS.apply_config and payload.get("rename_with_rollback") is True
        and not wireguard_rename_confirmed(payload, result)
    ):
        return "failed", {**result, "error": "WireGuard rename was not confirmed"}
    if task.type == WIREGUARD_TASKS.stop and stop_task_result_failed(result):
        return (
            "failed",
            {
                **result,
                "error": "wireguard stop command failed",
            },
        )
    if task.type in {
        "middleware.udp2raw.start", "middleware.udp2raw.stop", "middleware.mimic.start", "middleware.mimic.stop",
    }:
        # 旧 Agent 将服务命令的非零退出码包在 succeeded 里，不能放行依赖它的连接启动。
        commands = result.get("commands")
        if command_result_failed(result.get("command")) or (
            isinstance(commands, list) and any(command_result_failed(command) for command in commands)
        ):
            return "failed", {**result, "error": "middleware service command failed"}
    if task.type in (WIREGUARD_TASKS.status, GRE_TASKS.status):
        if result.get("runtime_status") not in (None, "running", "stopped", "unknown", "failed"):
            return "failed", {"error": "invalid runtime status"}
    if task.type == WIREGUARD_TASKS.read_config and not isinstance(result.get("config", ""), str):
        return "failed", {"error": "invalid WireGuard config result"}
    return status, result
