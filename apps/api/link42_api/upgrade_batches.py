"""主控按批处理升级。每轮独立事务，只有当前批次产生可领取的 Agent 任务。"""

from __future__ import annotations

import asyncio
from datetime import timedelta
import logging
from uuid import uuid4

from fastapi import HTTPException
from link42_common.time import utc_now
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from . import database, models
from .database import ensure_sqlite_transaction
from .database_results import affected_rows
from .node_tasks import enqueue_node_task
from .schemas.upgrade_batches import (
    PlannedMember,
    UpgradeBatchAction,
    UpgradeBatchRead,
    UpgradeBatchStart,
    UpgradeBatchSummary,
    UpgradeMember,
    UpgradeOverview,
)
from .task_lifecycle import apply_task_outcome, expire_task_if_overdue, fail_active_task
from .upgrade_progress import observe_upgrade
from .upgrade_queue import new_upgrade_task
from .upgrade_selection import (
    Batch, CheckedNode, Task, active_batch, inspect_nodes, node_identity, reserved_nodes, verify_selection,
)

logger = logging.getLogger("link42.api.upgrade_batches")
PICKUP_TIMEOUT = timedelta(minutes=10)
IN_FLIGHT = frozenset({"queued", "running", "confirming"})


def _summary(batch: Batch) -> UpgradeBatchSummary:
    return UpgradeBatchSummary.model_validate({
        "id": batch.id, "status": batch.status, "target_version": batch.target_version,
        "batch_size": batch.batch_size, "created_at": batch.created_at, "count": len(batch.members),
    })


def read_batch(batch: Batch) -> UpgradeBatchRead:
    return UpgradeBatchRead(
        **_summary(batch).model_dump(), revision=batch.revision, pause_reason=batch.pause_reason,
        members=[UpgradeMember.model_validate(row) for row in batch.members],
    )


def overview(db: Session) -> UpgradeOverview:
    ensure_sqlite_transaction(db)
    recent = [_summary(b) for b in db.scalars(select(Batch).order_by(Batch.id.desc()).limit(12))]
    try:
        version, checked = inspect_nodes(db, reserved=reserved_nodes(active_batch(db)))
    except (HTTPException, OSError):
        # 不能让损坏的发布目录阻断进行中批次的查看、暂停或停止。
        return UpgradeOverview(
            target_version="", nodes=[], recent=recent, issue="发布清单暂不可用，请检查主控发布目录后刷新预检",
        )
    return UpgradeOverview(
        target_version=version, nodes=[c.candidate for c in checked.values()],
        recent=recent,
    )


def _queue_wave(db: Session, wave: list[PlannedMember], checked: dict[int, CheckedNode]) -> None:
    deadline = utc_now() + PICKUP_TIMEOUT
    for member in wave:
        entry = checked[member.node_id]
        node = entry.node
        task = new_upgrade_task(db, node, entry.plan)
        task.deadline_at = deadline
        _, created = enqueue_node_task(db, task)
        if not created:
            raise HTTPException(status_code=409, detail="已有节点升级任务，请刷新预检")
        member.task_id = task.id
        member.upgrade_id = task.payload["upgrade_id"]
        member.status = "queued"
        node.agent_update_status = "queued"
        node.agent_last_error = None


def begin_batch(db: Session, request: UpgradeBatchStart) -> UpgradeBatchRead:
    ensure_sqlite_transaction(db, immediate=True)
    existing = db.scalar(select(Batch).where(Batch.request_id == request.request_id))
    if existing:
        if (existing.target_version != request.target_version or existing.batch_size != request.batch_size
                or [(m["node_id"], m["revision"]) for m in existing.members]
                != [(n.node_id, n.revision) for n in request.nodes]):
            raise HTTPException(status_code=409, detail="请求编号已被其他升级计划使用")
        return read_batch(existing)
    if active_batch(db, lock=True):
        raise HTTPException(status_code=409, detail="已有进行中的批量升级，请先查看进度")
    selected = verify_selection(db, request.nodes, request.target_version, "ready")
    members = [
        PlannedMember(node_id=c.node.id, name=c.node.name, current_version=c.node.agent_version,
                      revision=c.candidate.revision, identity=node_identity(c.node))
        for c in selected
    ]
    batch = Batch(
        request_id=request.request_id, active_slot=1, revision=uuid4().hex,
        target_version=request.target_version, batch_size=request.batch_size,
        status="running", members=[],
    )
    db.add(batch)
    try:
        db.flush()
        _queue_wave(db, members[:batch.batch_size], {c.node.id: c for c in selected})
        batch.members = [m.model_dump() for m in members]
        result = read_batch(batch)
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="已有升级任务，请刷新进度") from exc
    except HTTPException:
        db.rollback()
        raise
    logger.info("已创建 Agent 批量升级 id=%d count=%d", result.id, result.count)
    return result


def _fail(member: PlannedMember, message: str) -> None:
    member.status, member.reason = "failed", message


def _observe_member(db: Session, batch: Batch, member: PlannedMember) -> None:
    """任务成功可能只表示成功调度。必须等对应任务的目标版本和重启回执。"""
    node = db.get(models.Node, member.node_id, with_for_update=True, populate_existing=True)
    task = db.get(Task, member.task_id, populate_existing=True) if member.task_id else None
    if not node or not task or task.node_id != node.id or task.type != "agent.self_upgrade":
        _fail(member, "节点或原升级任务已变化，请重新预检")
        return
    if (not isinstance(task.payload, dict) or not member.upgrade_id
            or task.payload.get("upgrade_id") != member.upgrade_id
            or task.payload.get("target_version") != batch.target_version):
        if task.status == "pending" and member.identity == node_identity(node):
            fail_active_task(db, task, utc_now(), {"error": "升级任务快照不匹配"}, expected_status="pending")
        _fail(member, "原升级任务已变化，请重新预检")
        return
    if batch.status == "stopping" and task.status == "pending":
        cancelled = db.execute(
            update(Task).where(Task.id == task.id, Task.status == "pending")
            .values(status="cancelled", finished_at=utc_now(), result={"status": "cancelled", "reason": "管理员停止批量升级"})
            .execution_options(synchronize_session="fetch")
        )
        if affected_rows(cancelled) == 1:
            apply_task_outcome(db, task)
            member.status, member.reason = "cancelled", "领取前已停止"
            return
        db.refresh(task)
    if member.identity != node_identity(node):
        if task.status == "pending":
            fail_active_task(db, task, utc_now(), {"error": "节点身份已变化"}, expected_status="pending")
        # 已领取的任务无法撤回，仍等待其结束或超时。新凭据的回执不能放行下一批。
        if task.status != "running":
            _fail(member, "节点身份已变化，请核对升级结果")
            return
    if expire_task_if_overdue(db, task, utc_now()):
        _fail(member, "领取或执行升级超时")
        return
    if task.status == "pending":
        return
    if task.status == "running":
        member.status = "running"
        return
    if task.status == "succeeded":
        observe_upgrade(db, node)
        if node.agent_update_status == "ok" and node.agent_version == batch.target_version:
            member.status = "succeeded"
            return
        if task.finished_at is not None and node.agent_update_status in ("staged", "restarting", "succeeded"):
            member.status = "confirming"
            return
    if node.agent_update_status == "rolled_back":
        _fail(member, "升级失败，Agent 已回滚")
    elif task.status == "succeeded":
        _fail(member, "重启或目标版本未确认，请检查节点")
    else:
        _fail(member, "升级任务失败，请检查节点的 Agent 管理记录")


def _next_wave(db: Session, batch: Batch, wave: list[PlannedMember]) -> None:
    try:
        version, checked = inspect_nodes(db, ids=[m.node_id for m in wave], lock=True)
    except (HTTPException, OSError):
        batch.pause_reason = "发布清单暂不可用，恢复原清单后再继续。"
        batch.status = "paused"
        return
    if version != batch.target_version:
        batch.pause_reason = "目标版本已变化，请恢复原发布资源，或停止此批次后重新预检。"
        batch.status = "paused"
        return
    for m in wave:
        entry = checked.get(m.node_id)
        if not entry or entry.candidate.revision != m.revision:
            detail = entry.candidate.reason if entry and entry.candidate.mode != "ready" else "节点或发布资源已变化"
            _fail(m, detail)
            batch.status = "paused"
    if batch.status == "running":
        # 整组投递失败时只回滚本组，仍保留前一组的确认结果。
        pending = [member.model_copy() for member in wave]
        try:
            with db.begin_nested():
                _queue_wave(db, pending, checked)
        except (HTTPException, IntegrityError):
            batch.pause_reason = "本组未下发，请排除节点任务冲突后再继续。"
            batch.status = "paused"
        else:
            for member, queued in zip(wave, pending, strict=True):
                member.task_id, member.upgrade_id, member.status = queued.task_id, queued.upgrade_id, queued.status


def _advance(db: Session, batch: Batch) -> None:
    before = batch.status, batch.pause_reason
    members = [PlannedMember.model_validate(row) for row in batch.members]
    for m in members:
        if m.status in IN_FLIGHT:
            _observe_member(db, batch, m)
            if m.status == "failed" and batch.status == "running":
                batch.status = "paused"
        elif m.status == "waiting" and batch.status == "stopping":
            m.status, m.reason = "cancelled", "未下发"
    if not any(m.status in IN_FLIGHT for m in members):
        if batch.status == "running":
            # 继续时仍遵守已确认的分组，不能用后一批节点填补失败留下的空位。
            for offset in range(0, len(members), batch.batch_size):
                wave = [m for m in members[offset:offset + batch.batch_size] if m.status == "waiting"]
                if wave:
                    _next_wave(db, batch, wave)
                    break
        if not any(m.status in IN_FLIGHT or m.status == "waiting" for m in members):
            batch.active_slot = None
            if batch.status == "stopping":
                batch.status = "stopped"
            else:
                batch.status = "failed" if any(m.status == "failed" for m in members) else "completed"
    rows = [m.model_dump() for m in members]
    if rows != batch.members or before != (batch.status, batch.pause_reason):
        batch.members = rows
        batch.revision = uuid4().hex


def control_batch(db: Session, batch_id: int, change: UpgradeBatchAction) -> UpgradeBatchRead:
    ensure_sqlite_transaction(db, immediate=True)
    batch = active_batch(db, lock=True)
    if not batch or batch.id != batch_id or batch.revision != change.revision:
        raise HTTPException(status_code=409, detail="升级进度已改变，请刷新后重试")
    target = {
        ("running", "pause"): "paused", ("paused", "resume"): "running",
        ("running", "stop"): "stopping", ("paused", "stop"): "stopping",
    }.get((batch.status, change.action))
    if target is None:
        raise HTTPException(status_code=409, detail="当前批次不支持此操作")
    batch.status = target
    batch.pause_reason = ""
    batch.revision = uuid4().hex
    _advance(db, batch)
    result = read_batch(batch)
    db.commit()
    logger.info("管理员调整 Agent 批量升级 id=%d action=%s status=%s", batch_id, change.action, result.status)
    return result


def advance_batches() -> None:
    """空闲时只读索引，不占用 SQLite 写锁。并行进程在写事务内重新确认批次。"""
    with database.SessionLocal() as db:
        current = active_batch(db)
        if current is None or (current.status == "paused" and not any(
            m["status"] in IN_FLIGHT for m in current.members
        )):
            return
        db.rollback()
        ensure_sqlite_transaction(db, immediate=True)
        batch = active_batch(db, lock=True)
        if batch:
            previous = batch.status
            _advance(db, batch)
            batch_id, status = batch.id, batch.status
            db.commit()
            if status != previous:
                logger.info("Agent 批量升级状态变化 id=%d status=%s", batch_id, status)


async def run_batches(stop: asyncio.Event) -> None:
    while not stop.is_set():
        try:
            await asyncio.to_thread(advance_batches)
        except Exception:
            logger.exception("批量升级进度检查失败，已回滚本轮操作")
        try:
            await asyncio.wait_for(stop.wait(), timeout=3)
        except TimeoutError:
            pass
