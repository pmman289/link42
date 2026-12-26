"""主控的只读运维接口。任务列表绝不读取 payload 或 result。"""
from __future__ import annotations

from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from link42_common.time import utc_now
from link42_common.version import CONTROLLER_VERSION

from .database import get_db
from .models import AgentTask, LookingGlassQuery, Node, SystemSetting
from .system_settings import SETTING_CONTROLLER_VERSION
from .task_lifecycle import AGENT_TASK_RUNNING_TIMEOUT
from .telemetry import HttpMetrics, metrics


router = APIRouter(prefix="/api", tags=["运行状态"])
PositiveID = Annotated[int | None, Query(ge=1, le=2**63 - 1)]
Database = Annotated[Session, Depends(get_db)]
TaskState = Literal["pending", "running", "succeeded", "failed", "cancelled"]


class TaskActivity(BaseModel):
    """历史任务仅暴露定位与计时信息。允许旧库缺失时间及已删除节点。"""

    id: int
    node_id: int
    node_name: str | None
    change_plan_id: int | None
    type: str
    queue: str
    status: str
    created_at: datetime | None
    started_at: datetime | None
    finished_at: datetime | None
    deadline_at: datetime | None
    overdue: bool


class TaskPage(BaseModel):
    items: list[TaskActivity]
    next_before_id: int | None
    as_of: datetime


@router.get("/ready")
def readiness(db: Database) -> dict[str, str]:
    """仅在数据库可读且主控已经完成启动时返回就绪，不公布数据库配置。"""

    version = db.scalar(select(SystemSetting.value).where(SystemSetting.key == SETTING_CONTROLLER_VERSION))
    if version != CONTROLLER_VERSION:
        raise HTTPException(status_code=503, detail="controller not ready", headers={"Retry-After": "2"})
    return {"status": "ready"}


@router.get("/metrics")
def http_metrics() -> HttpMetrics:
    """管理员可查看本进程自启动以来的请求统计。"""

    return metrics.snapshot()


@router.get("/tasks")
def task_activity(
    db: Database,
    node_id: PositiveID = None,
    task_id: PositiveID = None,
    before_id: PositiveID = None,
    status: TaskState | None = None,
    queue: Literal["control", "query"] | None = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 30,
) -> TaskPage:
    """按新到旧分页。使用上一页末尾 ID，插入新任务不影响后续页面。"""

    now = utc_now()
    # 查询任务有两个不同的时限，领取后使用执行时限。仅标识超期，不在 GET 时写入。
    query_deadline = (
        select(LookingGlassQuery.deadline_at)
        .where(LookingGlassQuery.agent_task_id == AgentTask.id, LookingGlassQuery.node_id == AgentTask.node_id)
        .limit(1)
        .scalar_subquery()
    )
    statement = (
        select(
            AgentTask.id, AgentTask.node_id, Node.name.label("node_name"), AgentTask.change_plan_id,
            AgentTask.type, AgentTask.queue, AgentTask.status, AgentTask.created_at,
            AgentTask.started_at, AgentTask.finished_at, AgentTask.deadline_at,
            query_deadline.label("query_deadline"),
        )
        .outerjoin(Node, Node.id == AgentTask.node_id)
        .order_by(AgentTask.id.desc())
        .limit(limit + 1)
    )
    if node_id is not None:
        statement = statement.where(AgentTask.node_id == node_id)
    if task_id is not None:
        statement = statement.where(AgentTask.id == task_id)
    if before_id is not None:
        statement = statement.where(AgentTask.id < before_id)
    if status is not None:
        statement = statement.where(AgentTask.status == status)
    if queue is not None:
        statement = statement.where(AgentTask.queue == queue)

    rows = db.execute(statement).mappings().all()
    items = []
    for row in rows[:limit]:
        values = dict(row)
        execution_limit = values.pop("query_deadline")
        if row.status == "running":
            started = row.started_at or row.created_at
            values["deadline_at"] = (
                execution_limit if row.queue == "query" and execution_limit
                else started + AGENT_TASK_RUNNING_TIMEOUT if started else None
            )
        deadline = values["deadline_at"]
        values["overdue"] = row.status in {"pending", "running"} and deadline is not None and deadline <= now
        items.append(TaskActivity.model_validate(values))
    return TaskPage(items=items, next_before_id=items[-1].id if len(rows) > limit else None, as_of=now)
