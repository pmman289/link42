"""从 Agent 任务快照回写连接状态，统一处理终态与乱序上报。"""

from __future__ import annotations

from datetime import datetime
import json

from link42_common.connection_types import CONNECTION_TYPE_GRE, GRE_TASKS, WIREGUARD_TASKS, ConnectionTaskSet
from link42_common.diagnostics import scrub_text_for_log
from sqlalchemy import ColumnElement, or_, select, union_all
from sqlalchemy.orm import Session

from . import models
from .import_candidates import mark_import_candidate_available_for_interface
from .task_identity import candidate_target, payload_targets, task_dependency_id, task_targets

GUARDED_WRITES = {WIREGUARD_TASKS.apply_config, WIREGUARD_TASKS.start, WIREGUARD_TASKS.stop, WIREGUARD_TASKS.delete_config}


def _previous_name(extras: object) -> str | None:
    if isinstance(extras, dict) and isinstance(extras.get("previous_interface_name"), str):
        return extras["previous_interface_name"].strip() or None
    return None


def active_interface_name(interface: models.WireGuardInterface) -> str:
    """改名待部署时，查询、停止和删除仍针对已在节点上使用的名称。"""

    return _previous_name(interface.extras) or interface.name


def owns_wireguard_config(interface: models.WireGuardInterface) -> bool:
    """只有部署回执或明确接管才能取得节点文件的控制权。"""

    if not interface.managed:
        return False
    extras = interface.extras if isinstance(interface.extras, dict) else {}
    if "node_config_owned" in extras:
        return extras["node_config_owned"] is True
    # 旧库只有接管标志和部署快照。starting 也可能只是尚未领取的首次部署。
    return interface.source == "imported" or bool(interface.deployed_config)


def set_extra_value(
    model: models.WireGuardInterface | models.WireGuardPeer | models.ConnectionEndpoint,
    key: str,
    value: str | bool | None,
) -> None:
    """在 JSON extras 中保存可选扩展字段，空值会清理旧值。"""

    extras = dict(model.extras) if isinstance(model.extras, dict) else {}
    cleaned = value.strip() if isinstance(value, str) else value
    if cleaned is not None and cleaned != "":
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
    # deleted=False 也可能表示文件已不存在。空结果、其他名称或演练不能释放旧名。
    return (
        isinstance(cleanup, dict)
        and cleanup.get("interface_name", previous_interface_name) == previous_interface_name
        and isinstance(cleanup.get("deleted"), bool)
        and not cleanup.get("dry_run")
        and not cleanup.get("error")
    )


def _gre_previous_status(
    db: Session, task: models.AgentTask, target: models.ConnectionEndpoint, previous: str, result: dict,
) -> tuple[str | None, datetime | None]:
    """双名状态只能来自本次查询，不能拿早于改名或其他实例的结果补齐。"""

    if task.payload.get("previous_control_separate") is True:
        dependency = task_dependency_id(task)
        probe = db.get(models.AgentTask, dependency) if dependency is not None else None
        if (
            probe is None or probe.type != GRE_TASKS.status or probe.status != "succeeded"
            or not task_targets(probe, target) or not isinstance(probe.payload, dict)
            or probe.payload.get("connection_endpoint_id") != target.id
            or probe.payload.get("interface_name") != previous
            or probe.payload.get("config_identity") != task.payload.get("config_identity")
            or not isinstance(probe.result, dict)
        ):
            return None, None
        return probe.result.get("runtime_status"), probe.started_at
    report = result.get("previous_status")
    if not isinstance(report, dict) or report.get("interface_name") != previous:
        return None, None
    return report.get("runtime_status"), task.started_at


def wireguard_rename_confirmed(payload: dict, result: dict) -> bool:
    cleanup = result.get("rename_cleanup")
    if (
        not isinstance(cleanup, dict) or not payload.get("previous_interface_name")
        or cleanup.get("previous_interface_name") != payload["previous_interface_name"]
        or cleanup.get("dry_run") or cleanup.get("error")
    ):
        return False
    if payload.get("legacy_rename_after_apply") is True:
        deleted = cleanup.get("delete_config")
        return (
            isinstance(deleted, dict) and isinstance(deleted.get("changed"), bool)
            and not deleted.get("dry_run") and not deleted.get("error")
        )
    return cleanup.get("confirmed") is True


def should_clear_previous_interface_name(db: Session, task: models.AgentTask, result: dict) -> bool:
    """确认旧接口清理链路成功后才清除 previous_interface_name 标记。"""

    task_payload = task.payload if isinstance(task.payload, dict) else {}
    previous_interface_name = str(task_payload.get("previous_interface_name") or "").strip()
    if not previous_interface_name:
        return True
    if task_payload.get("rename_with_rollback") is True or task_payload.get("legacy_rename_after_apply") is True:
        return wireguard_rename_confirmed(task_payload, result)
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
    observation_start: datetime | None = None,
) -> bool:
    """分开判断已部署快照与运行状态，后排的停止不能抹掉此前真实写入的配置。"""

    model = models.AgentTask
    query = select(model.payload).where(model.node_id == task.node_id)
    # 已有 pending start 可以在编辑后改为依赖更新的 apply，其 ID 可能反而更小。
    dependency = task_dependency_id(task)
    if dependency is not None:
        query = query.where(model.id != dependency)

    writes = [tasks.apply_config, tasks.start] if tasks is GRE_TASKS else [tasks.apply_config]
    control = model.type.in_(writes if baseline else [tasks.apply_config, tasks.start, tasks.stop])
    succeeded = model.status == "succeeded"
    later: ColumnElement[bool]
    if baseline:
        # 读回先于本次写入完成时，即使查询编号更大也不能取代已经写入的配置。
        read: ColumnElement[bool] = model.type == tasks.read_config
        if task.type in writes and task.finished_at is not None:
            read = read & or_(model.started_at.is_(None), model.started_at > task.finished_at)
        later = succeeded & (control | read)
    else:
        later = control & (model.status != "cancelled")
        if task.type == tasks.status:
            later = later | ((model.type == tasks.status) & succeeded)

    # 新任务按节点、编号查找。在途查询还须检查同时领取的写操作，分别使用节点状态索引。
    checks = [query.where(model.id > task.id, later)]
    if task.type in (tasks.status, tasks.read_config):
        active = ["running"] if baseline else ["pending", "running"]
        checks.append(query.where(control, model.status.in_(active)))
        start = observation_start or task.started_at
        if start is not None:
            statuses = ["succeeded"] if baseline else ["succeeded", "failed"]
            checks.append(query.where(
                control, model.status.in_(statuses), model.finished_at >= start,
            ))
    # 先过滤索引列与时间窗口，避免为无关任务解析 JSON。
    target_match = candidate_target(db, target)
    newer = union_all(*(check.where(target_match) for check in checks))
    if not db.scalar(select(newer.exists())):
        return False
    # 仅在确有候选项时按需解密。整列旧密文可能属于另一接口，ID 也可能已被复用。
    with db.scalars(newer.execution_options(yield_per=1)) as payloads:
        return any(payload_targets(payload, target) for payload in payloads)


def _record_baseline(
    db: Session,
    task: models.AgentTask,
    target: models.WireGuardInterface | models.ConnectionEndpoint,
    tasks: ConnectionTaskSet,
    result: dict,
) -> None:
    """只从实际执行的任务或同一实例的读取结果恢复部署基线。"""

    if isinstance(target, models.WireGuardInterface) and task.type == tasks.delete_config:
        # 旧版改名需要单独删除旧文件。即使下一步失败，也不能再把旧名称视为可启动的部署。
        previous = _previous_name(target.extras)
        if previous and previous == task.payload.get("interface_name"):
            target.deployed_config = None
            set_extra_value(target, "previous_interface_name", None)
            set_extra_value(target, "node_config_owned", False)
        return
    gre_start = tasks is GRE_TASKS and task.type == tasks.start
    if not gre_start and task.type not in (tasks.apply_config, tasks.read_config):
        return
    if _superseded(db, task, target, tasks, baseline=True):
        return
    payload = task.payload
    if isinstance(target, models.WireGuardInterface):
        if task.type == tasks.apply_config:
            config = payload.get("config")
            if isinstance(config, str):
                target.deployed_config = config
                set_extra_value(target, "node_config_owned", True)
                set_extra_value(target, "replacing_import", None)
                set_extra_value(target, "legacy_replacement", None)
                if "requires_uci_backend" in payload:
                    set_extra_value(target, "deployed_on_uci", payload["requires_uci_backend"])
                if "uci_ownership" in payload:
                    set_extra_value(target, "uci_managed", True)
                if "expected_config_sha256" in payload:
                    set_extra_value(target, "file_guarded", True)
                if target.source == "imported" and target.import_path:
                    mark_import_candidate_available_for_interface(db, target, remove=True)
                    target.import_path = None
                    set_extra_value(target, "import_snapshot", None)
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
            if result.get("exists") is False and not config:
                # 文件已消失，后来创建的同名文件不继承本记录的操作授权。
                target.deployed_config = None
                set_extra_value(target, "node_config_owned", False)
                set_extra_value(target, "previous_interface_name", None)
            elif isinstance(config, str):
                target.deployed_config = config
    else:
        # 停止任务能取代运行状态，不能抹掉此前已完成的改名。排队中的写任务另有名称预留。
        if gre_start:
            previous = _previous_name(target.extras)
            if (
                previous and payload.get("interface_name") == target.interface_name
                and payload.get("previous_interface_name") == previous
                and gre_previous_config_cleanup_confirmed(task, result)
            ):
                set_extra_value(target, "previous_interface_name", None)
                set_extra_value(target, "previous_outer_ip_version", None)
            if result.get("config_applied") is not True:
                return
        transient = {"depends_on_task_id", "start_with_config", "previous_interface_name", "previous_outer_ip_version"}
        deployed = (
            {key: value for key, value in payload.items() if key not in transient}
            if gre_start or task.type == tasks.apply_config else result.get("config")
        )
        if isinstance(deployed, dict):
            target.deployed_config = json.dumps(deployed, ensure_ascii=False, sort_keys=True)


def apply_connection_result(db: Session, task: models.AgentTask) -> None:
    """在任务终态写入成功后同步同一配置实例，不独立提交事务。"""

    payload = task.payload if isinstance(task.payload, dict) else {}
    result = task.result if isinstance(task.result, dict) else {}
    if task.type in ("middleware.udp2raw.delete", "middleware.mimic.delete") and task.status == "succeeded":
        interface_id = payload.get("interface_id")
        if type(interface_id) is int and 0 < interface_id < 2**63:
            owner = db.get(models.WireGuardInterface, interface_id)
            if owner is not None and task_targets(task, owner) and (owner.extras or {}).get("middleware_cleanup_id") == task.id:
                set_extra_value(owner, "middleware_cleanup_id", None)
        return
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
    if (
        isinstance(target, models.WireGuardInterface)
        and task.type in (tasks.read_config, tasks.status)
        and target.source != "imported" and not owns_wireguard_config(target)
    ):
        # 已下发的旧版读取任务不能把同名的外部文件标记成草稿的成功部署。
        return
    if task.type in (tasks.read_config, tasks.status) and "interface_name" in payload:
        expected = active_interface_name(target) if isinstance(target, models.WireGuardInterface) else target.interface_name
        if payload["interface_name"] != expected:
            return
    if task.status == "succeeded":
        _record_baseline(db, task, target, tasks, result)
    if task.type not in (tasks.apply_config, tasks.start, tasks.stop, tasks.status):
        return
    previous_status = None
    observation_start = None
    if task.type == GRE_TASKS.status and isinstance(target, models.ConnectionEndpoint):
        previous = _previous_name(target.extras)
        if previous != payload.get("previous_interface_name"):
            return
        if previous:
            previous_status, observation_start = _gre_previous_status(db, task, target, previous, result)
    if _superseded(db, task, target, tasks, observation_start=observation_start):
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
            if isinstance(target, models.ConnectionEndpoint) and payload.get("previous_interface_name"):
                warning = f"旧接口 {payload['previous_interface_name']} 仍在运行，请重新部署或停止。"
                if previous_status == "running":
                    status = "running"
                    if not target.extras.get("last_error"):
                        set_extra_value(target, "last_error", warning)
                else:
                    if target.extras.get("last_error") == warning:
                        set_extra_value(target, "last_error", None)
                    if status != "running" and (previous_status != "stopped" or status is None):
                        status = "unknown"
            if status in ("running", "stopped", "unknown", "failed"):
                target.runtime_status = status
        elif task.type == tasks.stop:
            target.runtime_status = "stopped"
        elif task.type == tasks.start or isinstance(target, models.WireGuardInterface):
            target.runtime_status = "running"
        if isinstance(target, models.ConnectionEndpoint) and task.type in (tasks.start, tasks.stop):
            pending = _previous_name(target.extras) if task.type == tasks.start else None
            cleanup_warning = f"旧接口 {pending} 尚未确认清理，请重新部署或停止。" if pending else None
            set_extra_value(target, "last_error", cleanup_warning)
    if isinstance(target, models.ConnectionEndpoint):
        target.connection.status = gre_connection_status(target.connection)
