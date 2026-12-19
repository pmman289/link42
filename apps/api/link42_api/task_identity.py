"""用稳定的实例标识区分 SQLite 重用主键前后的配置。"""
from __future__ import annotations

import uuid

from sqlalchemy import event

from . import models


@event.listens_for(models.WireGuardInterface, "before_insert")
@event.listens_for(models.ConnectionEndpoint, "before_insert")
def _assign_new_instance(_mapper, _connection, item) -> None:
    """在配置首次入库时确定实例，避免两个首次并发操作分别生成不同标识。"""

    extras = item.extras if isinstance(item.extras, dict) else {}
    item.extras = {**extras, "config_instance": uuid.uuid4().hex}


def config_identity(item: models.WireGuardInterface | models.ConnectionEndpoint) -> str:
    """兼容地址池功能移除前已签发的标识和更早的未标记记录。"""

    extras = item.extras if isinstance(item.extras, dict) else {}
    token = extras.get("config_instance") or extras.get("ipam_incarnation")
    if not isinstance(token, str) or not token:
        token = uuid.uuid4().hex
        item.extras = {**extras, "config_instance": token}
    prefix = "wg" if isinstance(item, models.WireGuardInterface) else "gre"
    return f"{prefix}:{item.id}:{token}"


def task_targets(
    task: models.AgentTask,
    item: models.WireGuardInterface | models.ConnectionEndpoint | None,
) -> bool:
    """只将任务归到相同节点的同一个配置实例。"""

    if item is None or item.node_id != task.node_id:
        return False
    payload = task.payload if isinstance(task.payload, dict) else {}
    identity = payload.get("config_identity") or payload.get("ipam_owner")
    return not identity or identity == config_identity(item)


def task_dependency_id(task: models.AgentTask) -> int | None:
    """读取任务 payload 中的依赖任务 ID。"""

    task_payload = task.payload if isinstance(task.payload, dict) else {}
    raw_value = task_payload.get("depends_on_task_id")
    if raw_value in (None, ""):
        return None
    if isinstance(raw_value, (bool, float)):
        return None
    try:
        dependency_id = int(raw_value)
    except (TypeError, ValueError):
        return None
    return dependency_id if 0 < dependency_id < 2**63 else None
