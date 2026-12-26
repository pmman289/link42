"""保护节点上的真实设备名。配置记录消失或改名时，旧任务仍可能操作原设备。"""

from __future__ import annotations

from fastapi import HTTPException
from link42_common.connection_types import GRE_TASKS, WIREGUARD_TASKS
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import models
from .connection_state import (
    _previous_name,
    active_interface_name as active_interface_name,
    owns_wireguard_config as owns_wireguard_config,
    set_extra_value,
)
from .database import ensure_sqlite_transaction
from .task_queue import ConfigTarget, find_config_task

_DEVICE_WRITES = (
    WIREGUARD_TASKS.apply_config, WIREGUARD_TASKS.start, WIREGUARD_TASKS.stop, WIREGUARD_TASKS.delete_config,
    GRE_TASKS.apply_config, GRE_TASKS.start, GRE_TASKS.stop, GRE_TASKS.delete_config,
)
_MIDDLEWARE_CLEANUP = (
    "middleware.udp2raw.stop", "middleware.udp2raw.delete", "middleware.mimic.stop", "middleware.mimic.delete",
)


def _active_node_writes(node_id: int, types: tuple[str, ...]):
    return (
        models.AgentTask.node_id == node_id,
        models.AgentTask.status.in_(["pending", "running"]),
        models.AgentTask.type.in_(types),
    )


def require_node_cleanup_finished(db: Session, node_id: int) -> None:
    """删除节点会连同 Agent 队列一并清除，须保留未完成的清理。"""

    if db.scalar(select(models.AgentTask.id).where(
        *_active_node_writes(node_id, _DEVICE_WRITES + _MIDDLEWARE_CLEANUP),
    ).limit(1)) is not None:
        raise HTTPException(status_code=409, detail="node has unfinished connection tasks")
    if db.scalar(select(models.ConnectionCleanup.id).where(models.ConnectionCleanup.node_id == node_id).limit(1)):
        raise HTTPException(status_code=409, detail="node has unresolved connection cleanups")


def ensure_unique_interface_name(
    db: Session,
    node_id: int,
    name: str,
    exclude_interface_id: int | None = None,
    exclude_connection_endpoint_id: int | None = None,
    *,
    exclude_cleanup_id: int | None = None,
) -> None:
    """跨协议保留当前名、尚未清理的旧名和已删记录的在途任务所用名称。"""

    ensure_sqlite_transaction(db, immediate=True)
    unchanged = False
    for model, column, excluded in (
        (models.WireGuardInterface, models.WireGuardInterface.name, exclude_interface_id),
        (models.ConnectionEndpoint, models.ConnectionEndpoint.interface_name, exclude_connection_endpoint_id),
    ):
        # 旧名称和任务正文可能已加密。仅扫描当前节点所需的列，不加载密钥、结果或历史任务。
        for row_id, current, extras in db.execute(select(model.id, column, model.extras).where(model.node_id == node_id)):
            if row_id == excluded:
                unchanged |= current == name
            elif current == name:
                raise HTTPException(status_code=409, detail="interface name already exists on node")
            elif _previous_name(extras) == name:
                raise HTTPException(status_code=409, detail="interface name reserved by pending rename")
    if unchanged:
        return
    for payload in db.scalars(select(models.AgentTask.payload).where(*_active_node_writes(node_id, _DEVICE_WRITES))):
        if isinstance(payload, dict) and name in (payload.get("interface_name"), payload.get("previous_interface_name")):
            raise HTTPException(status_code=409, detail="interface name reserved by active task")
    cleanup = models.ConnectionCleanup
    if db.scalar(select(cleanup.id).where(
        cleanup.node_id == node_id, cleanup.id != exclude_cleanup_id,
        (cleanup.interface_name == name) | (cleanup.previous_name == name),
    ).limit(1)) is not None:
        raise HTTPException(status_code=409, detail="interface name reserved by unresolved cleanup")


def require_not_stopping(db: Session, target: ConfigTarget) -> None:
    """停止期间的启动会与之前的清理交错，不应只根据可能滞后的状态列放行。"""

    if isinstance(target, models.WireGuardInterface):
        types = [WIREGUARD_TASKS.stop, WIREGUARD_TASKS.delete_config, *_MIDDLEWARE_CLEANUP]
    else:
        types = [GRE_TASKS.stop, GRE_TASKS.delete_config]
    if find_config_task(db, target, types, ["pending", "running"]):
        raise HTTPException(status_code=409, detail="interface cleanup is still in progress")


def record_rename(db: Session, target: ConfigTarget, next_name: str) -> None:
    """连续编辑保留最初的设备名。尚未部署的草稿无需删除节点文件。"""

    if isinstance(target, models.WireGuardInterface):
        current = target.name
        tasks = WIREGUARD_TASKS
        manual = target.source != "managed-node"
        undeployed = not owns_wireguard_config(target)
    else:
        current = target.interface_name
        tasks = GRE_TASKS
        manual = undeployed = False
    if current == next_name:
        if (
            isinstance(target, models.WireGuardInterface) and _previous_name(target.extras)
            and find_config_task(db, target, [tasks.apply_config], ["running"])
        ):
            # 后续编辑不能重放正在执行的改名，也不能假定改名一定会成功。
            raise HTTPException(status_code=409, detail="a deployment is already active for this interface")
        return
    if isinstance(target, models.WireGuardInterface) and (target.extras or {}).get("replacing_import"):
        raise HTTPException(status_code=409, detail="complete the imported replacement before renaming")
    require_not_stopping(db, target)
    statuses = ["pending", "running"] if manual else ["running"]
    previous_name = _previous_name(target.extras)
    # 首次 GRE 改名可直接依赖已领取的旧任务。再次改名则可能同时遗留两个旧名称。
    if (isinstance(target, models.WireGuardInterface) or previous_name) and find_config_task(
        db, target, [tasks.apply_config, tasks.start], statuses,
    ):
        raise HTTPException(status_code=409, detail="a deployment is already active for this interface")
    if undeployed or previous_name == next_name:
        set_extra_value(target, "previous_interface_name", None)
    elif not previous_name:
        set_extra_value(target, "previous_interface_name", current)
