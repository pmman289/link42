"""连接中间层平台约束与部署、停止和清理顺序。"""

from __future__ import annotations

import re

from fastapi import HTTPException
from sqlalchemy.orm import Session

from . import models
from .node_runtime import (
    json_object,
    node_uses_openwrt_uci,
    require_online_node,
    require_task_supported,
)
from .task_queue import cancel_pending_config_tasks, find_config_task
from .wireguard_middleware import (
    middleware_task_payloads,
    mimic_endpoint_payloads,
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


def parse_kernel_major_minor(value: object) -> tuple[int, int]:
    """从平台上报的内核版本字符串中解析 major/minor。"""

    match = re.match(r"(\d+)\.(\d+)", str(value or ""))
    if not match:
        return (0, 0)
    return (int(match.group(1)), int(match.group(2)))


def node_supports_mimic_platform(node: models.Node) -> tuple[bool, str | None]:
    """判断节点平台是否满足 mimic 的系统、init 和内核要求。"""

    platform = json_object(node.agent_platform)
    if platform.get("is_openwrt") or node_uses_openwrt_uci(node):
        return False, "mimic is not supported on OpenWrt nodes"
    if str(platform.get("os") or "linux").lower() != "linux":
        return False, "mimic requires Linux nodes"
    if str(platform.get("service_manager") or "").lower() != "systemd":
        return False, "mimic requires systemd managed Linux nodes"
    kernel = platform.get("kernel_version") or platform.get("kernel")
    if parse_kernel_major_minor(kernel) <= (6, 1):
        return False, "mimic requires Linux kernel newer than 6.1"
    return True, None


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
        deployment_types = middleware_deployment_types(payload["plugin"])
        superseded = [key for key in deployment_types if not keep_pending_apply or key.endswith(".start")]
        cancel_pending_config_tasks(db, interface, superseded, "middleware configuration replaced or stopped")
        running = find_config_task(db, interface, deployment_types, ["running"])
        _, stop = enqueue_interface_task_once_with_task(
            db, interface, task_type, {**payload, **_after(running.id if running else None, cleanup=True)},
        )
        tails[interface.node_id] = stop.id
    return tails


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
