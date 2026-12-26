"""连接中间层平台约束与部署、停止和清理顺序。"""

from __future__ import annotations

from fastapi import HTTPException
from link42_common.connection_types import WIREGUARD_TASKS
from sqlalchemy.orm import Session

from . import models
from .node_runtime import (
    json_object,
    node_supports_mimic_platform,
    parse_kernel_major_minor as parse_kernel_major_minor,
    require_online_node,
    require_task_supported,
)
from .task_queue import cancel_pending_config_tasks, find_config_task
from .wireguard_middleware import (
    managed_link_middleware,
    middleware_task_payloads,
    mimic_endpoint_payloads,
    oriented_middleware,
    udp2raw_endpoint_payloads,
)
from .wireguard_tasks import (
    _after,
    enqueue_interface_task_once_with_task,
    middleware_deployment_types,
)


def require_udp2raw_supported(node: models.Node) -> None:
    """要求节点 Agent 支持 udp2raw 中间层。"""

    for task_type in ["middleware.install", "middleware.udp2raw.apply"]:
        require_task_supported(node, task_type)


def require_udp2raw_mode_supported(node: models.Node, raw_mode: str) -> None:
    """要求节点 Agent 支持所选 udp2raw 传输模式。"""

    require_udp2raw_supported(node)
    if raw_mode == "icmp" and "middleware.udp2raw.icmp" not in set(node.agent_capabilities or []):
        raise HTTPException(status_code=409, detail="agent does not support udp2raw ICMP mode")


def require_mimic_supported(node: models.Node) -> None:
    """要求节点当前版本和平台都支持部署 mimic。"""

    supported, reason = node_supports_mimic_platform(node)
    if not supported:
        raise HTTPException(status_code=409, detail=reason or "node does not support mimic middleware")
    require_task_supported(node, "middleware.mimic.apply")


def require_mimic_install_supported(node: models.Node) -> None:
    """要求节点支持通过 Agent 自动安装 mimic。"""

    supported, reason = node_supports_mimic_platform(node)
    if not supported:
        raise HTTPException(status_code=409, detail=reason or "node does not support installing mimic")
    require_task_supported(node, "middleware.install")
    capabilities = set(node.agent_capabilities or [])
    if "middleware.install.mimic" not in capabilities:
        raise HTTPException(status_code=409, detail="node does not support installing mimic")


def enqueue_middleware_tasks(
    db: Session,
    middleware: dict | None,
    local_interface: models.WireGuardInterface,
    peer_interface: models.WireGuardInterface,
    local_endpoint: str | None,
    peer_endpoint: str | None,
    local_endpoint_port: int | None = None,
    peer_endpoint_port: int | None = None,
    *,
    after: dict[int, int] | None = None,
    only_nodes: set[int] | None = None,
) -> dict[int, int]:
    """串起各节点自身的安装、代理配置和后续 WireGuard 部署。"""

    tails = dict(after or {})
    if not middleware:
        return tails
    plugin = middleware.get("type")
    interfaces = (local_interface, peer_interface)
    if plugin == "udp2raw":
        tasks = udp2raw_endpoint_payloads(middleware, *interfaces, local_endpoint, peer_endpoint)
    elif plugin == "mimic":
        tasks = mimic_endpoint_payloads(
            middleware, *interfaces, local_endpoint, peer_endpoint, local_endpoint_port, peer_endpoint_port,
        )
    else:
        raise HTTPException(status_code=400, detail="unsupported middleware type")
    for interface in interfaces:
        if only_nodes is not None and interface.node_id not in only_nodes:
            continue
        node = require_online_node(db, interface.node_id)
        if plugin == "mimic":
            require_mimic_supported(node)
            continue
        require_udp2raw_mode_supported(node, str(middleware.get("raw_mode") or "faketcp"))
        previous = tails.get(interface.node_id)
        _, install = enqueue_interface_task_once_with_task(
            db, interface, "middleware.install", {"plugin": "udp2raw", **_after(previous)},
            update_pending_payload=previous is not None, queue_after_running=previous is not None,
        )
        tails[interface.node_id] = install.id
    for interface, task_type, payload in tasks:
        node_id = interface.node_id
        if only_nodes is not None and node_id not in only_nodes:
            continue
        _, apply = enqueue_interface_task_once_with_task(
            db, interface, task_type, {**payload, **_after(tails.get(node_id))},
            update_pending_payload=True, queue_after_running=True,
        )
        tails[node_id] = apply.id
    return tails


def enqueue_middleware_stops(
    db: Session, middleware: dict, local: models.WireGuardInterface, peer: models.WireGuardInterface,
    *, keep_pending_apply: bool = False,
) -> dict[int, int]:
    """在旧部署任务结束后停止对应的实际实例。"""

    tails = {}
    for interface, task_type, payload in middleware_task_payloads(middleware, local, peer, "stop"):
        tails[interface.node_id] = _enqueue_middleware_stop(
            db, interface, task_type, payload, keep_pending_apply=keep_pending_apply,
        )
    return tails


def _enqueue_middleware_stop(
    db: Session, interface: models.WireGuardInterface, task_type: str, payload: dict,
    *, keep_pending_apply: bool = False, after: int | None = None,
) -> int:
    deployment_types = middleware_deployment_types(payload["plugin"])
    superseded = [key for key in deployment_types if not keep_pending_apply or key.endswith(".start")]
    cancel_pending_config_tasks(db, interface, superseded, "middleware configuration replaced or stopped")
    if after is None:
        running = find_config_task(db, interface, deployment_types, ["running"])
        after = running.id if running else None
    _, stop = enqueue_interface_task_once_with_task(
        db, interface, task_type, {**payload, **_after(after, cleanup=True)},
    )
    return stop.id


def _instance_fields(value: object) -> dict[str, str]:
    """仅允许清理实例所需的字段，绝不复制部署口令或转发配置。"""

    target = json_object(value)
    plugin = target.get("plugin")
    instance = target.get("instance")
    if isinstance(instance, str) and instance:
        if plugin == "udp2raw" and target.get("mode") in ("client", "server"):
            return {"plugin": plugin, "instance": instance, "mode": target["mode"]}
        bind = target.get("bind_interface")
        if plugin == "mimic" and isinstance(bind, str) and bind:
            return {"plugin": plugin, "instance": instance, "bind_interface": bind}
    raise HTTPException(status_code=409, detail="invalid middleware instance")


def detach_middleware(
    db: Session, interface: models.WireGuardInterface, removed: models.WireGuardInterface | None,
) -> None:
    """退役只保留另一端的实例定位信息，不派发停止或删除任务。"""

    extras = {k: v for k, v in json_object(interface.extras).items()
              if k not in {"managed_endpoint", "middleware", "middleware_instance"}}
    middleware = managed_link_middleware(interface)
    if middleware:
        if removed is not None:
            oriented = oriented_middleware(db, interface, removed)
            _, _, binding = middleware_task_payloads(oriented, interface, removed, "stop")[0]
        else:
            # 旧记录缺失双向接口引用时，只能采用这个配置实例自己的部署快照。
            apply = find_config_task(
                db, interface, [f"middleware.{middleware.get('type')}.apply"],
                ["pending", "running", "succeeded", "failed", "cancelled"],
            )
            binding = apply.payload if apply else {}
        extras["retained_middleware"] = _instance_fields(binding)
    interface.extras = extras


def _retained_middleware(interface: models.WireGuardInterface) -> dict[str, str] | None:
    target = json_object(interface.extras).get("retained_middleware")
    return _instance_fields(target) if target is not None else None


def enqueue_retained_middleware_start(db: Session, interface: models.WireGuardInterface) -> int | None:
    """管理员显式重启保留端时，先恢复它原有的代理实例。"""

    target = _retained_middleware(interface)
    if not target:
        return None
    _, start = enqueue_interface_task_once_with_task(db, interface, f"middleware.{target['plugin']}.start", target)
    return start.id


def enqueue_retained_middleware_stop(db: Session, interface: models.WireGuardInterface) -> int | None:
    """停止保留端时撤销尚未领取的代理部署，并等接口停止后再停代理。"""

    target = _retained_middleware(interface)
    if not target:
        return None
    stop = find_config_task(db, interface, [WIREGUARD_TASKS.stop], ["pending", "running"])
    return _enqueue_middleware_stop(
        db, interface, f"middleware.{target['plugin']}.stop", target, after=stop.id if stop else None,
    )


def enqueue_retained_middleware_cleanup(
    db: Session, interface: models.WireGuardInterface, *, delete_node_config: bool,
) -> int | None:
    """只删除记录时保留节点文件，明确要求同步清理时先停再删。"""

    target = _retained_middleware(interface)
    if not target:
        return None
    plugin = target["plugin"]
    if not delete_node_config:
        cancel_pending_config_tasks(db, interface, middleware_deployment_types(plugin), "interface deleted")
        return None
    stop = _enqueue_middleware_stop(db, interface, f"middleware.{plugin}.stop", target)
    _, cleanup = enqueue_interface_task_once_with_task(
        db, interface, f"middleware.{plugin}.delete", {**target, **_after(stop, cleanup=True)},
    )
    return cleanup.id


def enqueue_middleware_cleanup_tasks(
    db: Session,
    old_middleware: dict | None,
    new_middleware: dict | None,
    local_interface: models.WireGuardInterface,
    peer_interface: models.WireGuardInterface,
) -> dict[int, int]:
    """只有切换实例、角色或绑定网卡才需要删除，原地改参数由 apply 覆盖。"""

    interfaces = (local_interface, peer_interface)
    old = middleware_task_payloads(old_middleware, *interfaces, "delete")
    new = middleware_task_payloads(new_middleware, *interfaces, "delete")
    if not old_middleware or old == new:
        # 多次编辑可能比 Agent 领取更快，后续部署仍需等待已排队的清理。
        tails = {}
        for interface in interfaces:
            cleanup = find_config_task(
                db, interface, ["middleware.udp2raw.delete", "middleware.mimic.delete"], ["pending", "running"],
            )
            if cleanup is not None:
                tails[interface.node_id] = cleanup.id
        return tails

    same_type = bool(new_middleware and old_middleware.get("type") == new_middleware.get("type"))
    tails = enqueue_middleware_stops(db, old_middleware, *interfaces, keep_pending_apply=same_type)
    for interface, task_type, payload in old:
        _, delete_task = enqueue_interface_task_once_with_task(
            db, interface, task_type, {**payload, **_after(tails[interface.node_id], cleanup=True)},
        )
        tails[interface.node_id] = delete_task.id
    return tails
