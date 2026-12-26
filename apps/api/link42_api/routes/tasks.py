"""Agent 任务详情和执行结果。"""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from link42_common.time import utc_now
from sqlalchemy.orm import Session

from .. import models, schemas
from ..connection_cleanup import CleanupConfirmation, CleanupRead, list_cleanups, resolve_cleanup
from ..database import get_db
from ..schemas.validation import PathId
from ..task_lifecycle import expire_task_if_overdue

router = APIRouter(tags=["任务"])


@router.get("/api/connection-cleanups")
def list_connection_cleanups(db: Session = Depends(get_db)) -> list[CleanupRead]:
    """查看尚未收到清理成功回执的各节点。"""

    return list_cleanups(db)


@router.post("/api/connection-cleanups/{cleanup_id}/{action}")
def confirm_connection_cleanup(
    cleanup_id: PathId, action: Literal["retry", "dismiss"],
    payload: CleanupConfirmation, db: Session = Depends(get_db),
) -> dict[str, str]:
    """核对版本和设备名称后，重试失败步骤或放弃后续清理。"""

    return resolve_cleanup(db, cleanup_id, action, payload)


@router.get("/api/tasks/{task_id}", response_model=schemas.AgentTaskStatusRead)
def get_agent_task_status(task_id: PathId, db: Session = Depends(get_db)) -> models.AgentTask:
    """读取 Agent 任务状态，供 Web 前端轮询。"""

    task = db.get(models.AgentTask, task_id)
    if task is None:
        raise HTTPException(status_code=404, detail="task not found")
    if expire_task_if_overdue(db, task, utc_now()):
        db.commit()
        db.refresh(task)
    return task
