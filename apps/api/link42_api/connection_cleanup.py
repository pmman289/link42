"""保留明确要求的同步删除。清理失败须重新确认，不能重放任意历史任务。"""

from __future__ import annotations

from datetime import datetime
import logging
from typing import Literal
from uuid import uuid4

from fastapi import HTTPException
from link42_common.connection_types import GRE_TASKS, WIREGUARD_TASKS
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import models
from .connection_state import GUARDED_WRITES
from .database import ensure_sqlite_transaction
from .gre_service import split_previous_gre_control
from .interface_lifecycle import ensure_unique_interface_name
from .node_runtime import json_object, node_uses_openwrt_uci, require_online_node, require_task_supported
from .task_identity import config_identity, task_dependency_id
from .task_queue import ConfigTarget
from .wireguard_ownership import guard_error

logger = logging.getLogger("link42.api.cleanups")

# 只回放这一次删除操作内的停止、删除步骤。此前依赖的安装、写配置或启动均不允许重放。
_WG_DELETE = {WIREGUARD_TASKS.delete_config, "middleware.udp2raw.delete", "middleware.mimic.delete"}
_STEPS = {
    "wireguard": {*_WG_DELETE, "middleware.udp2raw.stop", "middleware.mimic.stop"},
    "gre": {GRE_TASKS.stop, GRE_TASKS.delete_config},
}
_CLEANUP_FIELDS = (
    "node_id", "config_identity", "interface_id", "connection_id", "connection_endpoint_id",
    "interface_name", "previous_interface_name", "expected_config_sha256", "plugin", "mode", "instance",
    "bind_interface", "previous_control_separate", "requires_uci_backend", "uci_ownership",
)


class CleanupRead(BaseModel):
    id: int
    revision: str
    task_id: int
    node_id: int
    node_name: str
    interface_name: str
    previous_name: str | None
    protocol: Literal["wireguard", "gre"]
    status: Literal["pending", "running", "failed", "cancelled"]
    updated_at: datetime


class CleanupConfirmation(BaseModel):
    model_config = ConfigDict(extra="forbid")
    revision: str = Field(pattern=r"^[a-f0-9]{32}$")
    interface_name: str = Field(min_length=1, max_length=32)


def track_cleanup(db: Session, target: ConfigTarget, task_id: int | None) -> None:
    """删除两端记录时各保留一个清理链尾和实例绑定。没有需要执行的动作就不占用名称。"""

    if task_id is None:
        return
    task = db.get(models.AgentTask, task_id)
    wg = isinstance(target, models.WireGuardInterface)
    identity = config_identity(target)
    if (
        task is None or task.node_id != target.node_id
        or task.type not in (_WG_DELETE if wg else {GRE_TASKS.delete_config})
        or json_object(task.payload).get("config_identity") != identity
        or task.status not in ("pending", "running")
    ):
        raise HTTPException(status_code=409, detail="cleanup task no longer matches this connection")
    payload = task.payload
    name = payload["interface_name"]
    previous = payload.get("previous_interface_name")
    if isinstance(target, models.WireGuardInterface) and name != target.name:
        # 未完成的改名可能仍在操作旧配置，但中间层清理引用新名称。
        previous = target.name
    db.add(models.ConnectionCleanup(
        revision=uuid4().hex, task_id=task.id, node_id=task.node_id, config_identity=identity,
        protocol="wireguard" if wg else "gre", interface_name=name, previous_name=previous,
        uci=node_uses_openwrt_uci(db.get(models.Node, task.node_id)),
    ))


def list_cleanups(db: Session) -> list[CleanupRead]:
    """仅读取未完成的摘要，不解密 Agent 的参数、错误或命令输出。"""

    item = models.ConnectionCleanup
    task = models.AgentTask
    rows = db.execute(
        select(
            item.id, item.revision, item.task_id, item.node_id, models.Node.name.label("node_name"),
            item.interface_name, item.previous_name, item.protocol, task.status, task.updated_at,
        )
        .join_from(item, task, task.id == item.task_id)
        .join_from(item, models.Node, models.Node.id == item.node_id)
        .where(task.node_id == item.node_id, task.status != "succeeded")
        .order_by(task.id.desc())
    )
    return [CleanupRead.model_validate(row) for row in rows.mappings()]


def _retry_steps(
    db: Session, item: models.ConnectionCleanup, task: models.AgentTask,
) -> list[models.AgentTask]:
    """从失败的最后一步回溯，已成功的前缀不重复执行。"""

    names = (item.interface_name, item.previous_name)
    steps: list[models.AgentTask] = []
    while True:
        payload = json_object(task.payload)
        if (
            task.node_id != item.node_id or task.queue != "control"
            or task.type not in _STEPS.get(item.protocol, set())
            or task.status not in ("failed", "cancelled")
            or payload.get("config_identity") != item.config_identity
            or payload.get("node_id") != item.node_id
            or payload.get("interface_name") is None or payload["interface_name"] not in names
            or (payload.get("previous_interface_name") and payload["previous_interface_name"] not in names)
            or len(steps) >= 8
        ):
            raise HTTPException(status_code=409, detail="cleanup task no longer matches this connection")
        steps.append(task)
        parent_id = task_dependency_id(task)
        if parent_id is None:
            break
        parent = db.get(models.AgentTask, parent_id, populate_existing=True)
        if parent is None or parent.node_id != task.node_id or parent.status in ("pending", "running"):
            raise HTTPException(status_code=409, detail="cleanup dependency unavailable")
        if parent.status == "succeeded" or parent.type not in _STEPS[item.protocol]:
            break
        task = parent
    return list(reversed(steps))


def _retry(db: Session, item: models.ConnectionCleanup, task: models.AgentTask) -> None:
    node = require_online_node(db, item.node_id, writing=True)
    if node_uses_openwrt_uci(node) != item.uci:
        raise HTTPException(status_code=409, detail="cleanup backend changed")
    for name in (item.interface_name, item.previous_name):
        if name:
            ensure_unique_interface_name(db, node.id, name, exclude_cleanup_id=item.id)
    steps = _retry_steps(db, item, task)
    for source in steps:
        require_task_supported(node, source.type)
        if source.type in GUARDED_WRITES and (issue := guard_error(node, source.payload)):
            raise HTTPException(status_code=409, detail=issue)

    previous_id = None
    for source in steps:
        payload = {key: source.payload[key] for key in _CLEANUP_FIELDS if key in source.payload}
        payload["requires_uci_backend"] = item.uci
        if previous_id is not None:
            payload["depends_on_task_id"] = previous_id
            if source.payload.get("continue_after_dependency_failure") is True:
                payload["continue_after_dependency_failure"] = True
        if source.type == GRE_TASKS.stop:
            payload = split_previous_gre_control(db, node, source.type, payload)
        replacement = models.AgentTask(node_id=node.id, type=source.type, payload=payload)
        db.add(replacement)
        db.flush()
        previous_id = replacement.id
        item.task_id = replacement.id
    item.revision = uuid4().hex


def resolve_cleanup(
    db: Session, cleanup_id: int, action: Literal["retry", "dismiss"], confirmation: CleanupConfirmation,
) -> dict[str, str]:
    """同一版本只允许作出一次决定。放弃不会取消运行任务，也不会向节点发送任何操作。"""

    ensure_sqlite_transaction(db, immediate=True)
    item = db.get(models.ConnectionCleanup, cleanup_id, with_for_update=True, populate_existing=True)
    if item is None or item.revision != confirmation.revision or item.interface_name != confirmation.interface_name:
        raise HTTPException(status_code=412, detail="cleanup confirmation changed")
    task = db.get(models.AgentTask, item.task_id, with_for_update=True, populate_existing=True)
    if task is None or task.node_id != item.node_id or task.status not in ("failed", "cancelled"):
        raise HTTPException(status_code=409, detail="cleanup still in progress")
    if action == "retry":
        _retry(db, item, task)
    else:
        db.delete(item)
    node_id, old_id = item.node_id, task.id
    db.commit()
    logger.info("节点清理 action=%s node_id=%s previous_task_id=%s", action, node_id, old_id)
    return {"status": "queued" if action == "retry" else "dismissed"}
