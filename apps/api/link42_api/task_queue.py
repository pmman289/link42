"""按配置实例合并任务，并按队列优先级领取可以执行的快照。"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from datetime import datetime
import json
import logging

from sqlalchemy import select, tuple_, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, load_only

from link42_common.connection_types import GRE_TASKS, WIREGUARD_TASKS
from link42_common.time import utc_now

from . import models
from .database import transaction_savepoint
from .task_identity import config_identity, task_dependency_id, task_targets
from .task_lifecycle import fail_active_task, is_task_ready_for_poll, update_change_plan_task_status


logger = logging.getLogger("link42.api.tasks")
# 单任务最大体积与 Agent 的有界响应读取上限配合。
MAX_AGENT_TASK_PAYLOAD_BYTES = 2 * 1024 * 1024
# 任务调度共用配置实例类型，不以可重用的数字主键作为唯一身份。
ConfigTarget = models.WireGuardInterface | models.ConnectionEndpoint


def find_config_task(
    db: Session,
    target: ConfigTarget,
    types: list[str],
    statuses: list[str],
) -> models.AgentTask | None:
    """同时核对节点、配置和实例标识，旧实例尚未执行的清理任务不能被新配置复用。"""

    field = "interface_id" if isinstance(target, models.WireGuardInterface) else "connection_endpoint_id"
    query = (
        select(models.AgentTask)
        .where(
            models.AgentTask.node_id == target.node_id,
            models.AgentTask.type.in_(types),
            models.AgentTask.status.in_(statuses),
            models.AgentTask.payload[field].as_integer() == target.id,
        )
        .order_by(models.AgentTask.id.desc())
        .execution_options(populate_existing=True)
    )
    return next((task for task in db.scalars(query) if task_targets(task, target)), None)


def cancel_pending_config_tasks(
    db: Session, target: ConfigTarget, types: list[str], reason: str,
) -> int:
    """按配置实例和节点取消待执行任务，领取已成功的任务由后续停止等待。"""

    field = "interface_id" if isinstance(target, models.WireGuardInterface) else "connection_endpoint_id"
    candidates = db.scalars(
        select(models.AgentTask).where(
            models.AgentTask.node_id == target.node_id,
            models.AgentTask.type.in_(types),
            models.AgentTask.status == "pending",
            models.AgentTask.payload[field].as_integer() == target.id,
        )
    )
    tasks = [task for task in candidates if task_targets(task, target)]
    if not tasks:
        return 0
    cancelled = db.execute(
        update(models.AgentTask)
        .where(models.AgentTask.id.in_([task.id for task in tasks]), models.AgentTask.status == "pending")
        .values(status="cancelled", result={"status": "cancelled", "reason": reason}, finished_at=utc_now())
        .execution_options(synchronize_session="fetch")
    )
    for plan_id in {task.change_plan_id for task in tasks if task.change_plan_id is not None}:
        plan = db.get(models.ChangePlan, plan_id)
        if plan is not None:
            update_change_plan_task_status(db, plan)
    return cancelled.rowcount


def _refresh_pending(
    db: Session, pending: models.AgentTask, task: models.AgentTask,
) -> bool:
    """仅替换尚未领取的任务，已有的清理顺序不能因为再次编辑而丢失。"""

    payload = dict(task.payload)
    dependency = task_dependency_id(pending)
    if dependency is not None:
        payload.setdefault("depends_on_task_id", dependency)
    refreshed = db.execute(
        update(models.AgentTask)
        .where(
            models.AgentTask.id == pending.id,
            models.AgentTask.node_id == task.node_id,
            models.AgentTask.status == "pending",
        )
        .values(payload=payload)
        .execution_options(synchronize_session="fetch")
    )
    if refreshed.rowcount == 1:
        return True
    db.refresh(pending)
    return False


def enqueue_config_task(
    db: Session,
    target: ConfigTarget,
    task: models.AgentTask,
    pending: models.AgentTask | None,
    *,
    update_pending_payload: bool,
    queue_after_running: bool,
) -> tuple[bool, models.AgentTask]:
    """两种协议共用入队、条件更新及唯一索引冲突处理，不提交调用方事务。"""

    if pending is not None:
        if not update_pending_payload:
            return False, pending
        if _refresh_pending(db, pending, task):
            return True, pending

    running = find_config_task(db, target, [task.type], ["running"])
    if running is not None:
        if not queue_after_running:
            return False, running
        task.payload.setdefault("depends_on_task_id", running.id)

    task.dedup_key = f"{config_identity(target)}:{task.type}"
    try:
        with transaction_savepoint(db):
            db.add(task)
            db.flush()
    except IntegrityError:
        existing = find_config_task(db, target, [task.type], ["pending", "running"])
        if existing is None or existing.dedup_key != task.dedup_key:
            raise
        if update_pending_payload and existing.status == "pending":
            if _refresh_pending(db, existing, task):
                return True, existing
        if queue_after_running and existing.status == "running":
            # 并发请求已经完成插入且 Agent 已领取，保留旧快照并排队最新版本。
            task.payload["depends_on_task_id"] = existing.id
            with transaction_savepoint(db):
                db.add(task)
                db.flush()
            return True, task
        return False, existing
    return True, task


def _candidate_pages(db: Session, node_id: int, page_size: int) -> Iterator[list[models.AgentTask]]:
    """按队列、优先级、ID 游标翻页，跳过被阻塞的队首且不因状态变化漏行。"""

    task = models.AgentTask
    order = (task.queue == "query", task.priority, task.id)
    query = (
        select(task)
        .options(load_only(task.id, task.type, task.priority, task.queue))
        .where(task.node_id == node_id, task.status == "pending")
        .order_by(*order)
        .limit(page_size)
    )
    page = list(db.scalars(query))
    while page:
        last = page[-1]
        cursor = (last.queue == "query", last.priority, last.id)
        yield page
        if len(page) < page_size:
            break
        page = list(db.scalars(query.where(tuple_(*order) > tuple_(*cursor))))


def _valid_payload(db: Session, task: models.AgentTask, now: datetime) -> bool:
    """孤立损坏或过大的历史任务，避免整批响应无法序列化。"""

    if not isinstance(task.payload, dict):
        issue = {"error": "agent task payload must be an object"}
    else:
        try:
            encoded = json.dumps(task.payload, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
            if len(encoded.encode("utf-8")) <= MAX_AGENT_TASK_PAYLOAD_BYTES:
                return True
        except (TypeError, ValueError, OverflowError, RecursionError):
            pass
        issue = {"error": "agent task payload exceeds response size limit", "max_bytes": MAX_AGENT_TASK_PAYLOAD_BYTES}
    fail_active_task(db, task, now, issue, expected_status="pending")
    logger.warning("Agent 任务内容异常 task_id=%s", task.id)
    return False


_WIREGUARD_WRITES = frozenset({
    WIREGUARD_TASKS.apply_config, WIREGUARD_TASKS.start, WIREGUARD_TASKS.stop, WIREGUARD_TASKS.delete_config,
    "middleware.install",
    *(f"middleware.{plugin}.{action}" for plugin in ("udp2raw", "mimic") for action in ("apply", "start", "stop", "delete")),
})
_GRE_WRITES = frozenset({GRE_TASKS.apply_config, GRE_TASKS.start, GRE_TASKS.stop, GRE_TASKS.delete_config})


def _write_target(task_type: str, interface_id: object, endpoint_id: object) -> tuple[str, int] | None:
    """同一端的服务与设备写入共享顺序，查询、其他协议和无关连接互不阻塞。"""

    if task_type in _WIREGUARD_WRITES and type(interface_id) is int:
        return ("wg", interface_id)
    if task_type in _GRE_WRITES and type(endpoint_id) is int:
        return ("gre", endpoint_id)
    return None


def _running_writes(db: Session, node_id: int) -> set[tuple[str, int]]:
    """只读数字键，避免在每次领取时解密所有正在运行的配置。"""

    task = models.AgentTask
    rows = db.execute(
        select(task.type, task.payload["interface_id"].as_integer(), task.payload["connection_endpoint_id"].as_integer())
        .where(task.node_id == node_id, task.status == "running", task.type.in_(_WIREGUARD_WRITES | _GRE_WRITES))
    )
    return {key for row in rows if (key := _write_target(*row)) is not None}


def claim_ready_tasks(
    db: Session,
    node: models.Node,
    now: datetime,
    supported: Callable[[models.Node, str], bool],
    *,
    batch_size: int,
    page_size: int,
) -> list[models.AgentTask]:
    """先筛选能力，再锁定并核对当前快照，只返回本轮真正领取的任务。"""

    tasks: list[models.AgentTask] = []
    running: set[tuple[str, int]] | None = None
    for page in _candidate_pages(db, node.id, page_size):
        eligible_ids = [task.id for task in page if supported(node, task.type)]
        if not eligible_ids:
            continue
        # SQLite 在心跳写入后持有写锁。其他数据库通过 FOR UPDATE 保护依赖与领取。
        db.flush()
        current = db.scalars(
            select(models.AgentTask)
            .where(
                models.AgentTask.id.in_(eligible_ids),
                models.AgentTask.node_id == node.id,
                models.AgentTask.status == "pending",
            )
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        by_id = {task.id: task for task in current}
        for task_id in eligible_ids:
            task = by_id.get(task_id)
            if task is None or not _valid_payload(db, task, now) or not is_task_ready_for_poll(db, task, now):
                continue
            key = _write_target(task.type, task.payload.get("interface_id"), task.payload.get("connection_endpoint_id"))
            if key is not None:
                if running is None:
                    running = _running_writes(db, node.id)
                if key in running:
                    continue
            claimed = db.execute(
                update(models.AgentTask)
                .where(
                    models.AgentTask.id == task.id,
                    models.AgentTask.node_id == node.id,
                    models.AgentTask.status == "pending",
                )
                .values(status="running", started_at=now)
                .execution_options(synchronize_session="fetch")
            )
            if claimed.rowcount == 1:
                tasks.append(task)
                if key is not None and running is not None:
                    running.add(key)
                if len(tasks) == batch_size:
                    return tasks
    return tasks
