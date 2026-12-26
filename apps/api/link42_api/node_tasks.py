"""同一节点升级、导入扫描和软件安装的互斥与重复请求处理。"""

from __future__ import annotations

from fastapi import HTTPException
from link42_common.time import utc_now
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import models
from .database import ensure_sqlite_transaction
from .task_lifecycle import expire_task_if_overdue


def lock_node(db: Session, node_id: int) -> models.Node:
    """先锁定节点再核对其能力与任务。SQLite 在首次 SELECT 前取得写锁。"""

    ensure_sqlite_transaction(db, immediate=True)
    node = db.get(models.Node, node_id, with_for_update=True, populate_existing=True)
    if node is None:
        raise HTTPException(status_code=404, detail="node not found")
    return node


def enqueue_node_task(db: Session, task: models.AgentTask) -> tuple[models.AgentTask, bool]:
    """调用者持有节点写锁。旧任务可无幂等键，仍需按动作及插件确认归属。"""

    model = models.AgentTask
    candidates = db.scalars(
        select(model)
        .where(
            model.node_id == task.node_id,
            model.type == task.type,
            model.status.in_(["pending", "running"]),
        )
        .order_by(model.id.desc())
        .execution_options(populate_existing=True)
    )
    now = utc_now()
    for existing in candidates:
        payload = existing.payload if isinstance(existing.payload, dict) else {}
        if task.type == "middleware.install" and payload.get("plugin") != task.payload.get("plugin"):
            continue
        if expire_task_if_overdue(db, existing, now):
            continue
        if task.type == "agent.self_upgrade" and payload.get("target_version") != task.payload.get("target_version"):
            raise HTTPException(status_code=409, detail="agent upgrade to another version is already active")
        return existing, False
    db.add(task)
    db.flush()
    return task, True
