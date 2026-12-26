"""用稳定的实例标识区分 SQLite 重用主键前后的配置。"""
from __future__ import annotations

import uuid

from sqlalchemy import ColumnElement, event, false, func, or_, select
from sqlalchemy.orm import Session

from . import models


ConfigTarget = models.WireGuardInterface | models.ConnectionEndpoint


def legacy_document(db: Session, table: type[models.AgentTask] | type[models.ChangePlan]) -> ColumnElement[bool]:
    """旧 SQLite 库的整列密文是 JSON 字符串，不能用子路径提取 ID。"""

    if db.get_bind().dialect.name == "sqlite":
        return func.json_type(table.payload) == "text"
    return false()


def candidate_target(db: Session, target: ConfigTarget) -> ColumnElement[bool]:
    """先缩小到数字 ID 匹配的任务及整列密文，解密后还需核对实例。"""

    model = models.AgentTask
    field = "interface_id" if isinstance(target, models.WireGuardInterface) else "connection_endpoint_id"
    return or_(model.payload[field].as_integer() == target.id, legacy_document(db, model))


def legacy_plan_ids(
    db: Session, statuses: list[str], interface_ids: set[int], *, node_id: int | None = None,
) -> list[int]:
    """仅解密整列保存的存量计划，避免误取消其他节点或接口的计划。"""

    plan = models.ChangePlan
    matching = []
    query = select(plan.id, plan.payload).where(plan.status.in_(statuses), legacy_document(db, plan))
    for plan_id, payload in db.execute(query.execution_options(yield_per=16)):
        value = payload.get("task_payload") if isinstance(payload, dict) else None
        if not isinstance(value, dict):
            continue
        if (type(value.get("interface_id")) is int and value["interface_id"] in interface_ids) or (
            node_id is not None and type(value.get("node_id")) is int and value["node_id"] == node_id
        ):
            matching.append(plan_id)
    return matching


@event.listens_for(models.WireGuardInterface, "before_insert")
@event.listens_for(models.ConnectionEndpoint, "before_insert")
def _assign_new_instance(_mapper, _connection, item) -> None:
    """在配置首次入库时确定实例，避免两个首次并发操作分别生成不同标识。"""

    extras = item.extras if isinstance(item.extras, dict) else {}
    item.extras = {**extras, "config_instance": uuid.uuid4().hex}


def config_identity(item: ConfigTarget) -> str:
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
    item: ConfigTarget | None,
) -> bool:
    """只将任务归到相同节点的同一个配置实例。"""

    if item is None or item.node_id != task.node_id:
        return False
    return payload_targets(task.payload, item)


def payload_targets(payload: object, item: ConfigTarget) -> bool:
    field = "interface_id" if isinstance(item, models.WireGuardInterface) else "connection_endpoint_id"
    if not isinstance(payload, dict) or type(payload.get(field)) is not int or payload[field] != item.id:
        return False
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
