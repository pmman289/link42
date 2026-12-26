"""从 Agent 任务快照回写连接状态，统一处理终态与乱序上报。"""

from __future__ import annotations

import json

from link42_common.connection_types import CONNECTION_TYPE_GRE, GRE_TASKS, WIREGUARD_TASKS, ConnectionTaskSet
from link42_common.diagnostics import scrub_text_for_log
from sqlalchemy import ColumnElement, or_, select
from sqlalchemy.orm import Session

from . import models
from .task_identity import task_dependency_id, task_targets


def set_extra_value(
    model: models.WireGuardInterface | models.WireGuardPeer | models.ConnectionEndpoint,
    key: str,
    value: str | None,
) -> None:
    """在 JSON extras 中保存可选扩展字段，空值会清理旧值。"""

    extras = dict(model.extras) if isinstance(model.extras, dict) else {}
    cleaned = value.strip() if value else None
    if cleaned:
        extras[key] = cleaned
    else:
        extras.pop(key, None)
    model.extras = extras


def gre_connection_status(connection: models.Connection) -> str:
    """根据两端状态聚合 GRE 连接展示状态。"""

    statuses = [endpoint.runtime_status for endpoint in connection.endpoints]
    if any(status == "failed" for status in statuses):
        return "failed"
    if statuses and all(status == "running" for status in statuses):
        return "running"
    if any(status in {"starting", "stopping"} for status in statuses):
        return "changing"
    if statuses and all(status == "stopped" for status in statuses):
        return "stopped"
    return "partial" if "running" in statuses else "unknown"


def agent_task_error_summary(result: dict, _depth: int = 0) -> str | None:
    """从 Agent 任务结果中提取适合展示给用户的失败摘要。"""

    for key in ["error", "message", "stderr", "stdout"]:
        value = str(result.get(key) or "").strip()
        if value:
            return scrub_text_for_log(value, limit=500)
    if _depth >= 12:
        return None
    for value in result.values():
        if isinstance(value, dict):
            nested = agent_task_error_summary(value, _depth=_depth + 1)
            if nested:
                return nested
    return None


def gre_previous_config_cleanup_confirmed(task: models.AgentTask, result: dict) -> bool:
    """判断 GRE 启动任务是否已经确认清理过旧接口配置。"""

    task_payload = task.payload if isinstance(task.payload, dict) else {}
    previous_interface_name = str(task_payload.get("previous_interface_name") or "").strip()
    if not previous_interface_name:
        return True
    cleanup = result.get("previous_config_cleanup")
    if not isinstance(cleanup, dict):
        return False
    return not cleanup.get("dry_run")


def should_clear_previous_interface_name(db: Session, task: models.AgentTask, result: dict) -> bool:
    """确认旧接口清理链路成功后才清除 previous_interface_name 标记。"""

    task_payload = task.payload if isinstance(task.payload, dict) else {}
    previous_interface_name = str(task_payload.get("previous_interface_name") or "").strip()
    if not previous_interface_name:
        return True
    dependency_id = task_dependency_id(task)
    if dependency_id is not None:
        dependency = db.get(models.AgentTask, dependency_id)
        return dependency is not None and dependency.status == "succeeded"
    rename_cleanup = result.get("rename_cleanup")
    return isinstance(rename_cleanup, dict) and not rename_cleanup.get("dry_run")


def _superseded(
    db: Session,
    task: models.AgentTask,
    target: models.WireGuardInterface | models.ConnectionEndpoint,
    tasks: ConnectionTaskSet,
    *,
    baseline: bool = False,
) -> bool:
    """分开判断已部署快照与运行状态，后排的停止不能抹掉此前真实写入的配置。"""

    key = "interface_id" if isinstance(target, models.WireGuardInterface) else "connection_endpoint_id"
    later = models.AgentTask.id > task.id
    conflict: ColumnElement[bool]
    if baseline:
        # 只有已成功的写入或读回才能取代实际部署快照。
        conflict = (
            later
            & models.AgentTask.type.in_([tasks.apply_config, tasks.read_config])
            & (models.AgentTask.status == "succeeded")
        )
    else:
        control = models.AgentTask.type.in_([tasks.apply_config, tasks.start, tasks.stop])
        conflict = later & control & (models.AgentTask.status != "cancelled")
        if task.type == tasks.status:
            # 状态查询即使更晚入队，也可能早于排队中的控制任务执行。
            conflict = or_(
                conflict,
                control & models.AgentTask.status.in_(["pending", "running"]),
                later & (models.AgentTask.type == tasks.status) & (models.AgentTask.status == "succeeded"),
            )
    query = select(models.AgentTask.id).where(
        models.AgentTask.node_id == task.node_id,
        models.AgentTask.payload[key].as_integer() == target.id,
        conflict,
    )
    # 已有 pending start 可以在编辑后改为依赖更新的 apply，其 ID 可能反而更小。
    dependency = task_dependency_id(task)
    if dependency is not None:
        query = query.where(models.AgentTask.id != dependency)
    return db.scalar(query.limit(1)) is not None


def _record_baseline(
    db: Session,
    task: models.AgentTask,
    target: models.WireGuardInterface | models.ConnectionEndpoint,
    tasks: ConnectionTaskSet,
    result: dict,
) -> None:
    """只从实际执行的任务或同一实例的读取结果恢复部署基线。"""

    if task.type not in (tasks.apply_config, tasks.read_config) or _superseded(db, task, target, tasks, baseline=True):
        return
    payload = task.payload
    if isinstance(target, models.WireGuardInterface):
        if task.type == tasks.apply_config:
            config = payload.get("config")
            if isinstance(config, str):
                target.deployed_config = config
            extras = target.extras if isinstance(target.extras, dict) else {}
            if (
                payload.get("interface_name") == target.name
                and payload.get("previous_interface_name") == extras.get("previous_interface_name")
                and should_clear_previous_interface_name(db, task, result)
            ):
                set_extra_value(target, "previous_interface_name", None)
        elif not (
            result.get("config_backend") == "openwrt-uci"
            and result.get("exists") is False and not result.get("config")
        ):
            config = result.get("config")
            if isinstance(config, str):
                target.deployed_config = config
    else:
        deployed = (
            {key: value for key, value in payload.items() if key != "depends_on_task_id"}
            if task.type == tasks.apply_config else result.get("config")
        )
        if isinstance(deployed, dict):
            target.deployed_config = json.dumps(deployed, ensure_ascii=False, sort_keys=True)


def apply_connection_result(db: Session, task: models.AgentTask) -> None:
    """在任务终态写入成功后同步同一配置实例，不独立提交事务。"""

    payload = task.payload if isinstance(task.payload, dict) else {}
    result = task.result if isinstance(task.result, dict) else {}
    if task.type.startswith("wireguard."):
        tasks = WIREGUARD_TASKS
        item_id = payload.get("interface_id")
    elif task.type.startswith("gre."):
        tasks = GRE_TASKS
        item_id = payload.get("connection_endpoint_id")
    else:
        return
    if type(item_id) is not int or not 0 < item_id < 2**63:
        return
    target = (
        db.get(models.WireGuardInterface, item_id)
        if tasks is WIREGUARD_TASKS
        else db.get(models.ConnectionEndpoint, item_id)
    )
    if target is None or not task_targets(task, target):
        return
    if isinstance(target, models.ConnectionEndpoint) and (
        target.connection is None or target.connection.protocol_type != CONNECTION_TYPE_GRE
    ):
        return
    if task.status == "succeeded":
        _record_baseline(db, task, target, tasks, result)
    if task.type not in (tasks.apply_config, tasks.start, tasks.stop, tasks.status):
        return
    if _superseded(db, task, target, tasks):
        return

    if task.status in {"failed", "cancelled"}:
        if task.type == tasks.status:
            return
        target.runtime_status = "failed"
        if isinstance(target, models.ConnectionEndpoint):
            set_extra_value(target, "last_error", agent_task_error_summary(result) or "Agent 任务执行失败")
    elif task.status == "succeeded":
        if task.type == tasks.status:
            status = result.get("runtime_status")
            if status in ("running", "stopped", "unknown", "failed"):
                target.runtime_status = status
        elif task.type == tasks.stop:
            target.runtime_status = "stopped"
        elif task.type == tasks.start or isinstance(target, models.WireGuardInterface):
            target.runtime_status = "running"
        if isinstance(target, models.ConnectionEndpoint) and task.type in (tasks.start, tasks.stop):
            set_extra_value(target, "last_error", None)
            if (
                task.type == tasks.start
                and payload.get("interface_name") == target.interface_name
                and payload.get("previous_interface_name") == target.extras.get("previous_interface_name")
                and gre_previous_config_cleanup_confirmed(task, result)
            ):
                set_extra_value(target, "previous_interface_name", None)
    if isinstance(target, models.ConnectionEndpoint):
        target.connection.status = gre_connection_status(target.connection)
