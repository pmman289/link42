"""WireGuard 配置实例的部署、停止、替换与清理。"""

from __future__ import annotations

import logging

from fastapi import HTTPException
from link42_common.connection_types import WIREGUARD_SAFE_RENAME, WIREGUARD_TASKS
from sqlalchemy import or_, update
from sqlalchemy.orm import Session

from . import models
from .connection_drivers import connection_driver_for_interface
from .connection_state import GUARDED_WRITES, set_extra_value
from .import_candidates import mark_import_candidate_available_for_interface
from .interface_lifecycle import active_interface_name, owns_wireguard_config
from .monitoring import delete_link_monitors_where
from .node_runtime import node_uses_openwrt_uci, require_task_supported
from .task_identity import config_identity, legacy_plan_ids
from .task_lifecycle import expire_stale_running_agent_tasks
from .task_queue import (
    cancel_pending_config_tasks,
    enqueue_config_task,
    find_config_task,
)
from .task_summary import summarize_agent_task
from .wireguard_ownership import attach_guard, legacy_rename_supported

logger = logging.getLogger(__name__)


def _after(task_id: int | None, *, cleanup: bool = False) -> dict:
    """普通部署要求依赖成功，清理任务还需处理前序操作部分失败的情况。"""

    if task_id is None:
        return {}
    if cleanup:
        return {"depends_on_task_id": task_id, "continue_after_dependency_failure": True}
    return {"depends_on_task_id": task_id}


def middleware_deployment_types(plugin: str) -> list[str]:
    """只清理绑定在本接口的任务，节点级安装任务没有 interface_id。"""

    types = [f"middleware.{plugin}.apply", f"middleware.{plugin}.start"]
    if plugin == "udp2raw":
        types.append("middleware.install")
    return types


def create_interface_task(
    interface: models.WireGuardInterface,
    task_type: str,
    payload_extra: dict | None = None,
    change_plan_id: int | None = None,
) -> models.AgentTask:
    """为单个 WireGuard 配置创建 Agent 任务。"""

    payload = {
        "node_id": interface.node_id,
        "interface_id": interface.id,
        "interface_name": interface.name,
    }
    if payload_extra:
        payload.update(payload_extra)
    payload["config_identity"] = config_identity(interface)
    return models.AgentTask(
        node_id=interface.node_id,
        change_plan_id=change_plan_id,
        type=task_type,
        payload=payload,
    )


def get_interface_task(
    db: Session,
    interface_id: int,
    task_type: str,
    statuses: list[str],
) -> models.AgentTask | None:
    """读取某接口指定状态的同类型任务。"""

    interface = db.get(models.WireGuardInterface, interface_id)
    return find_config_task(db, interface, [task_type], statuses) if interface is not None else None


def has_active_interface_task(db: Session, interface_id: int, task_type: str) -> bool:
    """判断某接口是否已有同类型待执行任务，保证用户重复点击时幂等。"""

    return get_interface_task(db, interface_id, task_type, ["pending", "running"]) is not None


def enqueue_interface_task_once(
    db: Session,
    interface: models.WireGuardInterface,
    task_type: str,
    payload_extra: dict | None = None,
    update_pending_payload: bool = False,
    queue_after_running: bool = False,
) -> bool:
    """幂等创建接口任务；已存在待执行任务时不重复入队。"""

    changed, _ = enqueue_interface_task_once_with_task(
        db,
        interface,
        task_type,
        payload_extra=payload_extra,
        update_pending_payload=update_pending_payload,
        queue_after_running=queue_after_running,
    )
    return changed


def enqueue_interface_task_once_with_task(
    db: Session,
    interface: models.WireGuardInterface,
    task_type: str,
    payload_extra: dict | None = None,
    update_pending_payload: bool = False,
    queue_after_running: bool = False,
) -> tuple[bool, models.AgentTask]:
    """幂等创建接口任务，并返回参与排队的任务对象。"""

    expire_stale_running_agent_tasks(db, node_id=interface.node_id)
    pending_task = get_interface_task(db, interface.id, task_type, ["pending"])
    node = db.get(models.Node, interface.node_id)
    if node is not None:
        require_task_supported(node, task_type)
    candidate = create_interface_task(interface, task_type, payload_extra=payload_extra)
    if node is not None and task_type.startswith("middleware."):
        candidate.payload["requires_uci_backend"] = node_uses_openwrt_uci(node)
    if node is not None and task_type in GUARDED_WRITES:
        running = None
        if task_type in (WIREGUARD_TASKS.apply_config, WIREGUARD_TASKS.stop):
            running = get_interface_task(db, interface.id, WIREGUARD_TASKS.apply_config, ["running"])
        attach_guard(node, interface, candidate.payload, after_apply=running)
    changed, task = enqueue_config_task(
        db, interface, candidate, pending_task,
        update_pending_payload=update_pending_payload,
        queue_after_running=queue_after_running,
    )
    if changed:
        logger.info("创建或更新接口任务 task=%s", summarize_agent_task(task))
    return changed, task


def cancel_pending_interface_deployment_tasks(db: Session, interface: models.WireGuardInterface) -> int:
    """撤销同一配置实例的部署，包括旧 Agent 改名时尚未领取的前置清理。"""

    tasks = connection_driver_for_interface(interface).tasks
    types = [tasks.apply_config, tasks.start]
    previous = active_interface_name(interface)
    if previous != interface.name:
        cleanup = find_config_task(db, interface, [tasks.delete_config], ["pending"])
        if cleanup is None:
            stop = find_config_task(db, interface, [tasks.stop], ["pending"])
            if stop is not None and stop.payload.get("legacy_rename_after_apply") is True:
                types.append(tasks.stop)
        if cleanup is not None and cleanup.payload.get("interface_name") == previous:
            # 原 stop 可能依赖也将被撤销的中间层部署。后续按实际运行名独立排队停止。
            types.extend([tasks.stop, tasks.delete_config])
    return cancel_pending_config_tasks(
        db, interface, types, "interface deployment superseded by stop or delete",
    )


def running_interface_deployment_task_id(db: Session, interface: models.WireGuardInterface) -> int | None:
    """返回接口当前运行中的 apply/start 任务，供停止任务建立依赖。"""

    driver = connection_driver_for_interface(interface)
    task = find_config_task(db, interface, [driver.tasks.apply_config, driver.tasks.start], ["running"])
    return task.id if task is not None else None


def cancel_pending_interface_tasks(
    db: Session,
    interface_id: int,
    task_type: str,
    reason: str,
) -> int:
    """取消指定接口的未执行任务，避免旧 payload 在清理任务之前执行。"""

    interface = db.get(models.WireGuardInterface, interface_id)
    if interface is None:
        return 0
    return cancel_pending_config_tasks(db, interface, [task_type], reason)


def queue_interface_stop(db: Session, interface: models.WireGuardInterface) -> None:
    """运行状态可能滞后，停止时也要取消未来的部署、等待已领取的部署。"""

    cancel_pending_interface_deployment_tasks(db, interface)
    running = find_config_task(db, interface, [WIREGUARD_TASKS.apply_config, WIREGUARD_TASKS.start], ["running"])
    name = active_interface_name(interface)
    if running is None:
        if interface.runtime_status == "stopped":
            return
        if not owns_wireguard_config(interface) or find_config_task(
            db, interface, [WIREGUARD_TASKS.delete_config], ["running"],
        ):
            # 从未写入，或改名已经完成旧名的停止并开始删除。不能再按同名操作其他文件。
            interface.runtime_status = "stopped"
            return
    else:
        # 编辑 B 后的启动仍可能实际启动 A。可回滚改名失败时，由领取逻辑切回旧名。
        name = running.payload.get("interface_name") or name
    running_id = running.id if running else None
    enqueue_interface_task_once_with_task(
        db, interface, WIREGUARD_TASKS.stop,
        {"interface_name": name, **_after(running_id, cleanup=owns_wireguard_config(interface))},
        update_pending_payload=running_id is not None,
    )
    interface.runtime_status = "stopping"


def require_stopped_for_delete(db: Session, interface: models.WireGuardInterface) -> None:
    """不能在执行中的写入之后遗留一个已无主控记录的服务。"""

    tasks = [WIREGUARD_TASKS.apply_config, WIREGUARD_TASKS.start, WIREGUARD_TASKS.stop, WIREGUARD_TASKS.delete_config]
    for plugin in ("udp2raw", "mimic"):
        tasks.extend(middleware_deployment_types(plugin))
    if interface.runtime_status != "stopped" or find_config_task(db, interface, tasks, ["running"]):
        raise HTTPException(status_code=409, detail="wireguard interface must be stopped before delete")


def cancel_draft_interface_change_plans(db: Session, interface_id: int) -> None:
    """删除接口时作废草稿，避免 SQLite 复用 ID 后旧计划误关联新接口。"""

    db.execute(
        update(models.ChangePlan)
        .where(
            models.ChangePlan.status == "draft",
            or_(
                models.ChangePlan.payload["task_payload"]["interface_id"].as_integer() == interface_id,
                models.ChangePlan.id.in_(legacy_plan_ids(db, ["draft"], {interface_id})),
            ),
        )
        .values(status="cancelled")
        .execution_options(synchronize_session="fetch")
    )


def _owned_previous_name(interface: models.WireGuardInterface) -> str | None:
    """升级前尚未部署的改名草稿可能残留旧名，不能将它当作文件归属凭证。"""

    previous = active_interface_name(interface)
    if previous == interface.name:
        return None
    if owns_wireguard_config(interface) or (interface.extras or {}).get("replacing_import"):
        return previous
    set_extra_value(interface, "previous_interface_name", None)
    return None


def enqueue_apply_config(
    db: Session,
    interface: models.WireGuardInterface,
    enable_on_boot: bool = True,
    *,
    after: int | None = None,
) -> bool:
    """幂等下发某个受管接口配置。"""

    driver = connection_driver_for_interface(interface)
    previous_interface_name = _owned_previous_name(interface)
    if previous_interface_name:
        node = db.get(models.Node, interface.node_id)
        if node is not None and WIREGUARD_SAFE_RENAME in (node.agent_capabilities or []):
            payload = driver.build_apply_payload(interface, enable_on_boot=enable_on_boot)
            return enqueue_interface_task_once(
                db, interface, driver.tasks.apply_config,
                payload_extra={**payload, "rename_with_rollback": True, **_after(after)},
                update_pending_payload=True, queue_after_running=True,
            )
        legacy = legacy_rename_supported(node)
        if (interface.extras or {}).get("replacing_import") and not legacy:
            raise HTTPException(status_code=409, detail="agent no longer supports WireGuard file checks")
        logger.info(
            "接口改名部署将先停止旧接口 node_id=%s interface_id=%s previous=%s current=%s",
            interface.node_id,
            interface.id,
            previous_interface_name,
            interface.name,
        )
        cancel_pending_interface_tasks(
            db,
            interface.id,
            driver.tasks.apply_config,
            "interface rename cleanup must run before apply_config",
        )
        previous_payload = {"interface_name": previous_interface_name, **_after(after)}
        if legacy:
            previous_payload["legacy_rename_after_apply"] = True
        _, stop_task = enqueue_interface_task_once_with_task(
            db,
            interface,
            driver.tasks.stop,
            payload_extra=previous_payload,
            update_pending_payload=True,
        )
        apply_payload = driver.build_apply_payload(interface, enable_on_boot=enable_on_boot)
        if legacy:
            apply_payload.update(legacy_rename_after_apply=True, depends_on_task_id=stop_task.id)
        else:
            _, delete_task = enqueue_interface_task_once_with_task(
                db, interface, driver.tasks.delete_config,
                payload_extra={**previous_payload, "depends_on_task_id": stop_task.id},
                update_pending_payload=True,
            )
            apply_payload["depends_on_task_id"] = delete_task.id
        changed, _ = enqueue_interface_task_once_with_task(
            db,
            interface,
            driver.tasks.apply_config,
            payload_extra=apply_payload,
            update_pending_payload=True,
            queue_after_running=True,
        )
        return changed
    return enqueue_interface_task_once(
        db,
        interface,
        driver.tasks.apply_config,
        payload_extra={**driver.build_apply_payload(interface, enable_on_boot=enable_on_boot), **_after(after)},
        update_pending_payload=True,
        queue_after_running=True,
    )


def release_observation(db: Session, interface: models.WireGuardInterface) -> None:
    """已明确授权替换观察记录。节点文件由对应版本的部署任务处理。"""

    mark_import_candidate_available_for_interface(db, interface, remove=True)
    delete_link_monitors_where(db, models.LinkMonitor.interface_id == interface.id)
    cancel_draft_interface_change_plans(db, interface.id)
    db.delete(interface)


def queue_replace_interface(db: Session, interface: models.WireGuardInterface) -> models.AgentTask:
    """兼容不支持可恢复改名的旧 Agent。"""

    driver = connection_driver_for_interface(interface)
    cancel_pending_interface_deployment_tasks(db, interface)
    running_id = running_interface_deployment_task_id(db, interface)
    stop_payload = (
        {"depends_on_task_id": running_id, "continue_after_dependency_failure": True}
        if running_id is not None
        else None
    )
    _, stop_task = enqueue_interface_task_once_with_task(
        db,
        interface,
        driver.tasks.stop,
        payload_extra=stop_payload,
        update_pending_payload=True,
    )
    # Replacement explicitly takes ownership; cleanup must precede the new
    # deployment even when the old interface was observation-only.
    delete_payload = {"depends_on_task_id": stop_task.id} if stop_task is not None else None
    _, cleanup = enqueue_interface_task_once_with_task(
        db,
        interface,
        driver.tasks.delete_config,
        payload_extra=delete_payload,
        update_pending_payload=True,
    )
    release_observation(db, interface)
    return cleanup


def create_change_plan_agent_tasks(
    db: Session,
    plan: models.ChangePlan,
    task_type: str,
    task_payload: dict,
) -> list[models.AgentTask]:
    """按计划 payload 创建 Agent 任务；接口改名时附加受依赖保护的清理任务。"""

    interface_id = task_payload.get("interface_id")
    interface = db.get(models.WireGuardInterface, interface_id) if interface_id else None
    if interface is not None:
        task_payload = {**task_payload, "config_identity": config_identity(interface)}
        node = db.get(models.Node, task_payload["node_id"])
        if node is not None and task_type in GUARDED_WRITES:
            attach_guard(node, interface, task_payload)
        if task_payload.get("previous_interface_name") and not _owned_previous_name(interface):
            task_payload.pop("previous_interface_name")
    else:
        task_payload = {key: value for key, value in task_payload.items() if key not in {"config_identity", "ipam_owner"}}
    previous_interface_name = str(task_payload.get("previous_interface_name") or "").strip()
    if interface is not None and previous_interface_name and previous_interface_name != task_payload.get("interface_name"):
        driver = connection_driver_for_interface(interface)
        if task_type == driver.tasks.apply_config:
            node = db.get(models.Node, task_payload["node_id"])
            if node is not None and WIREGUARD_SAFE_RENAME in (node.agent_capabilities or []):
                task = models.AgentTask(
                    node_id=node.id, change_plan_id=plan.id, type=task_type,
                    payload={**task_payload, "rename_with_rollback": True},
                )
                db.add(task)
                return [task]
            legacy = legacy_rename_supported(node)
            if node is not None:
                require_task_supported(node, driver.tasks.stop)
                if not legacy:
                    require_task_supported(node, driver.tasks.delete_config)
            previous_payload = {
                "node_id": task_payload["node_id"],
                "interface_id": interface.id,
                "interface_name": previous_interface_name,
                "config_identity": config_identity(interface),
            }
            if node is not None:
                attach_guard(node, interface, previous_payload)
            if legacy:
                previous_payload["legacy_rename_after_apply"] = True
            stop_task = models.AgentTask(
                node_id=task_payload["node_id"],
                change_plan_id=plan.id,
                type=driver.tasks.stop,
                payload=previous_payload,
            )
            db.add(stop_task)
            db.flush()
            if legacy:
                apply_task = models.AgentTask(
                    node_id=task_payload["node_id"], change_plan_id=plan.id, type=task_type,
                    payload={**task_payload, "depends_on_task_id": stop_task.id, "legacy_rename_after_apply": True},
                )
                db.add(apply_task)
                return [stop_task, apply_task]
            delete_task = models.AgentTask(
                node_id=task_payload["node_id"],
                change_plan_id=plan.id,
                type=driver.tasks.delete_config,
                payload={**previous_payload, "depends_on_task_id": stop_task.id},
            )
            db.add(delete_task)
            db.flush()
            apply_task = models.AgentTask(
                node_id=task_payload["node_id"],
                change_plan_id=plan.id,
                type=task_type,
                payload={**task_payload, "depends_on_task_id": delete_task.id},
            )
            db.add(apply_task)
            return [stop_task, delete_task, apply_task]

    task = models.AgentTask(
        node_id=task_payload["node_id"],
        change_plan_id=plan.id,
        type=task_type,
        payload=task_payload,
    )
    db.add(task)
    return [task]
