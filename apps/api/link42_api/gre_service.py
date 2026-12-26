"""GRE 地址族、配置快照和任务依赖。"""

from __future__ import annotations

import ipaddress
import json
import logging
from typing import Any

from fastapi import HTTPException
from link42_common.connection_types import CONNECTION_TYPE_GRE, GRE_START_WITH_CONFIG, GRE_TASKS
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from . import models, schemas
from .database import ensure_sqlite_transaction
from .node_runtime import json_object, node_uses_openwrt_uci, parse_version, require_task_supported
from .task_identity import config_identity
from .task_queue import (
    cancel_pending_config_tasks,
    enqueue_config_task,
    find_config_task,
)
from .task_summary import summarize_agent_task

logger = logging.getLogger(__name__)


def require_gre_supported(node: models.Node, outer_ip_version: int = 4) -> None:
    """要求节点 Agent 支持指定外层地址族的 GRE 连接任务。"""

    require_task_supported(node, GRE_TASKS.apply_config)
    if outer_ip_version == 6 and "gre.ipv6.encaplimit" not in (node.agent_capabilities or []):
        raise HTTPException(status_code=409, detail="agent does not support GRE over IPv6 encaplimit control")


def gre_outer_ip_version(values: list[str | None]) -> int:
    """校验 GRE 外层地址全部同族并返回地址版本。"""

    try:
        versions = {ipaddress.ip_address(value).version for value in values if value}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="invalid gre outer address") from exc
    if len(versions) != 1:
        raise HTTPException(status_code=400, detail="gre outer addresses must use the same IP version")
    return versions.pop()


def gre_effective_mtu(mtu: int | None, outer_ip_version: int) -> int:
    """返回 GRE 显式 MTU，未填写时按外层地址族使用推荐值。"""

    return mtu if mtu is not None else (1456 if outer_ip_version == 6 else 1476)


def validate_gre_payload(payload: schemas.GreManagedConnectionCreate | schemas.GreManagedConnectionUpdate) -> None:
    """执行跨字段 GRE 业务校验。"""

    if not payload.risk_accepted:
        raise HTTPException(status_code=400, detail="gre risk must be accepted")
    if ipaddress.ip_address(payload.local_outer_ip) == ipaddress.ip_address(payload.peer_outer_ip):
        raise HTTPException(status_code=400, detail="gre outer addresses must be different")
    outer = gre_outer_mapping(payload)
    outer_version = gre_outer_ip_version(list(outer.values()))
    if any(
        ipaddress.ip_address(outer[f"{side}_bind_ip"]) == ipaddress.ip_address(outer[f"{side}_remote_ip"])
        for side in ("local", "peer")
    ):
        raise HTTPException(status_code=400, detail="gre endpoint local and remote addresses must be different")
    if outer_version == 4 and payload.ttl is not None and not payload.pmtudisc:
        raise HTTPException(status_code=400, detail="gre ttl requires pmtu discovery")
    if outer_version == 4 and payload.encaplimit is not None:
        raise HTTPException(status_code=400, detail="encaplimit is only supported by GRE over IPv6")


def validate_manual_gre_payload(
    payload: schemas.GreManualConnectionCreate | schemas.GreManualConnectionUpdate,
) -> None:
    """执行手动单端 GRE 的跨字段业务校验。"""

    if not payload.risk_accepted:
        raise HTTPException(status_code=400, detail="gre risk must be accepted")
    if ipaddress.ip_address(payload.outer_local_ip) == ipaddress.ip_address(payload.outer_remote_ip):
        raise HTTPException(status_code=400, detail="gre endpoint local and remote addresses must be different")
    outer_version = gre_outer_ip_version([payload.outer_local_ip, payload.outer_remote_ip])
    if outer_version == 4 and payload.ttl is not None and not payload.pmtudisc:
        raise HTTPException(status_code=400, detail="gre ttl requires pmtu discovery")
    if outer_version == 4 and payload.encaplimit is not None:
        raise HTTPException(status_code=400, detail="encaplimit is only supported by GRE over IPv6")


def gre_outer_mapping(payload: schemas.GreManagedConnectionCreate | schemas.GreManagedConnectionUpdate) -> dict[str, str]:
    """把标准两地址和可选 NAT/EIP 覆盖字段合并成两端实际 GRE local/remote。"""

    return {
        "local_bind_ip": payload.local_bind_ip or payload.local_outer_ip,
        "local_remote_ip": payload.local_remote_ip or payload.peer_outer_ip,
        "peer_bind_ip": payload.peer_bind_ip or payload.peer_outer_ip,
        "peer_remote_ip": payload.peer_remote_ip or payload.local_outer_ip,
    }


def gre_protocol_config(local_outer_ip: str, remote_outer_ip: str, payload: schemas.GreManagedConnectionCreate | schemas.GreManagedConnectionUpdate) -> dict:
    """生成单端 GRE 协议配置 JSON。"""

    return {
        "outer_local_ip": local_outer_ip,
        "outer_remote_ip": remote_outer_ip,
        "key": payload.gre_key,
        "ttl": payload.ttl,
        "pmtudisc": payload.pmtudisc,
        "encaplimit": payload.encaplimit,
    }


def manual_gre_protocol_config(
    payload: schemas.GreManualConnectionCreate | schemas.GreManualConnectionUpdate,
) -> dict[str, Any]:
    """生成手动单端 GRE 的协议配置和外部对端备注。"""

    return {
        "outer_local_ip": payload.outer_local_ip,
        "outer_remote_ip": payload.outer_remote_ip,
        "key": payload.gre_key,
        "ttl": payload.ttl,
        "pmtudisc": payload.pmtudisc,
        "encaplimit": payload.encaplimit,
        "peer_interface_name": payload.peer_interface_name,
        "peer_tunnel_ips": payload.peer_tunnel_ips,
    }


def gre_task_payload(endpoint: models.ConnectionEndpoint) -> dict[str, Any]:
    """把 GRE 端点转换为 Agent 任务 payload。"""

    previous_interface_name = str(json_object(endpoint.extras).get("previous_interface_name") or "").strip()
    # 历史配置里的扩展字段不能覆盖端点身份或注入任务依赖。
    config = json_object(endpoint.protocol_config)
    fields = ("outer_local_ip", "outer_remote_ip", "key", "ttl", "pmtudisc", "encaplimit", "peer_interface_name", "peer_tunnel_ips")
    payload = {
        "node_id": endpoint.node_id,
        "connection_id": endpoint.connection_id,
        "connection_endpoint_id": endpoint.id,
        "interface_name": endpoint.interface_name,
        "tunnel_ips": endpoint.tunnel_ips or [],
        "routes": endpoint.routes or [],
        "mtu": endpoint.mtu,
        **{key: config[key] for key in fields if key in config},
    }
    if previous_interface_name and previous_interface_name != endpoint.interface_name:
        payload["previous_interface_name"] = previous_interface_name
        previous_family = json_object(endpoint.extras).get("previous_outer_ip_version")
        if previous_family in ("4", "6"):
            payload["previous_outer_ip_version"] = int(previous_family)
    payload["config_identity"] = config_identity(endpoint)
    return payload


def _deployed_gre_config(endpoint: models.ConnectionEndpoint) -> dict[str, Any]:
    """历史快照可能为空或无法解析，不能据此跳过重新部署。"""

    try:
        return json_object(json.loads(endpoint.deployed_config or "{}"))
    except (ValueError, RecursionError):
        return {}


def require_retargetable_gre(endpoint: models.ConnectionEndpoint) -> None:
    """两阶段改名可能已写入新文件、尚未删除旧文件，此时再次改名会遗失其中一个名称。"""

    if (
        json_object(endpoint.extras).get("previous_interface_name")
        and _deployed_gre_config(endpoint).get("interface_name") == endpoint.interface_name
    ):
        raise HTTPException(status_code=409, detail="complete the pending GRE rename before changing the interface name")


def split_previous_gre_control(
    db: Session, node: models.Node, task_type: str, payload: dict[str, Any],
) -> dict[str, Any]:
    """0.6 的 stop、status 只识别 interface_name，先单独处理旧设备。"""

    if (
        task_type not in (GRE_TASKS.stop, GRE_TASKS.status) or not payload.get("previous_interface_name")
        or payload.get("previous_control_separate") is True or parse_version(node.agent_version) >= (0, 7, 0)
    ):
        return payload
    previous = dict(payload)
    previous["interface_name"] = previous.pop("previous_interface_name")
    if "previous_outer_ip_version" in previous:
        previous["outer_ip_version"] = previous.pop("previous_outer_ip_version")
    first = models.AgentTask(
        node_id=node.id, type=task_type, payload=previous,
        dedup_key=f"{payload['config_identity']}:{task_type}:previous",
    )
    db.add(first)
    db.flush()
    # 旧名 stop 需要在部署失败后执行。新名 stop 必须等旧名成功，才能确认整端已停止。
    current = {**payload, "depends_on_task_id": first.id, "previous_control_separate": True}
    current.pop("continue_after_dependency_failure", None)
    return current


def create_connection_endpoint_task(
    db: Session,
    endpoint: models.ConnectionEndpoint,
    task_type: str,
    payload_extra: dict | None = None,
    *,
    update_pending_payload: bool = False,
    queue_after_running: bool = False,
) -> models.AgentTask:
    """创建通用连接端点 Agent 任务。"""

    node = db.get(models.Node, endpoint.node_id)
    if node is not None:
        require_task_supported(node, task_type)
    payload = gre_task_payload(endpoint)
    if payload_extra:
        payload.update(payload_extra)
    if node is not None and task_type in (GRE_TASKS.stop, GRE_TASKS.delete_config):
        payload["requires_uci_backend"] = node_uses_openwrt_uci(node)
    pending = find_config_task(db, endpoint, [task_type], ["pending"])
    if node is not None and task_type in (GRE_TASKS.stop, GRE_TASKS.status) and payload.get("previous_interface_name"):
        # 调用方已锁定连接。重复 stop、delete 和查询都复用链尾，不得改写第一步的依赖。
        active = pending or find_config_task(db, endpoint, [task_type], ["running"])
        if active is not None:
            return active
        payload = split_previous_gre_control(db, node, task_type, payload)
    changed, task = enqueue_config_task(
        db, endpoint, models.AgentTask(node_id=endpoint.node_id, type=task_type, payload=payload), pending,
        update_pending_payload=update_pending_payload,
        queue_after_running=queue_after_running,
    )
    if changed:
        logger.info("创建或更新连接端点任务 task=%s", summarize_agent_task(task))
    return task


def enqueue_gre_start(db: Session, endpoint: models.ConnectionEndpoint) -> None:
    """已回退的旧设备可能仍在运行。重试应部署新快照，原部署尚在执行时只复用任务。"""

    extras = json_object(endpoint.extras)
    retry = bool(extras.get("previous_interface_name") or extras.get("last_error"))
    if endpoint.runtime_status == "running" and not retry:
        return
    if find_config_task(db, endpoint, [GRE_TASKS.apply_config, GRE_TASKS.start], ["pending", "running"]):
        return
    # 旧节点的 apply 可能已被 stop 取消。只在上次成功快照相同时单独启动。
    if (
        retry or GRE_START_WITH_CONFIG in (endpoint.node.agent_capabilities or [])
        or _deployed_gre_config(endpoint) != gre_task_payload(endpoint)
    ):
        enqueue_gre_apply_and_start(db, endpoint)
    else:
        create_connection_endpoint_task(db, endpoint, GRE_TASKS.start)
        endpoint.runtime_status = "starting"


def enqueue_gre_apply_and_start(db: Session, endpoint: models.ConnectionEndpoint) -> None:
    """为 GRE 端点下发部署并启动任务。"""

    # 已领取任务的 payload 是执行快照；编辑时更新待执行任务或在其后排队，
    # 不能复用旧 apply/start 后仅保存数据库期望状态。
    running = find_config_task(
        db, endpoint, [GRE_TASKS.apply_config, GRE_TASKS.start, GRE_TASKS.stop], ["running"],
    )
    node = db.get(models.Node, endpoint.node_id)
    if node is not None and GRE_START_WITH_CONFIG in (node.agent_capabilities or []):
        # 新 Agent 在一个任务中写入、启动和回退。先执行独立 apply 会覆盖唯一的旧配置。
        if find_config_task(db, endpoint, [GRE_TASKS.apply_config], ["pending"]):
            cancel_pending_config_tasks(
                db, endpoint, [GRE_TASKS.apply_config, GRE_TASKS.start], "replaced by combined GRE startup",
            )
        combined: dict[str, Any] = {"start_with_config": True}
        if running is not None:
            combined["depends_on_task_id"] = running.id
        create_connection_endpoint_task(
            db, endpoint, GRE_TASKS.start, combined,
            update_pending_payload=True, queue_after_running=True,
        )
        endpoint.runtime_status = "starting"
        return
    apply_task = create_connection_endpoint_task(
        db, endpoint, GRE_TASKS.apply_config,
        {"depends_on_task_id": running.id} if running is not None else None,
        update_pending_payload=True, queue_after_running=True,
    )
    create_connection_endpoint_task(
        db,
        endpoint,
        GRE_TASKS.start,
        {"depends_on_task_id": apply_task.id},
        update_pending_payload=True, queue_after_running=True,
    )
    endpoint.runtime_status = "starting"


def cancel_pending_gre_deployment_tasks(db: Session, endpoint_id: int) -> int:
    """停止或删除时取消尚未领取的 GRE 部署链，避免旧任务重新拉起接口。"""

    endpoint = db.get(models.ConnectionEndpoint, endpoint_id)
    if endpoint is None:
        return 0
    return cancel_pending_config_tasks(
        db, endpoint, [GRE_TASKS.apply_config, GRE_TASKS.start], "GRE deployment superseded by stop or delete",
    )


def running_gre_deployment_task_id(db: Session, endpoint_id: int) -> int | None:
    """返回同一配置实例正在执行的部署或启动任务。"""

    endpoint = db.get(models.ConnectionEndpoint, endpoint_id)
    if endpoint is None:
        return None
    task = find_config_task(db, endpoint, [GRE_TASKS.apply_config, GRE_TASKS.start], ["running"])
    return task.id if task is not None else None


def get_gre_connection_or_404(db: Session, connection_id: int, *, writing: bool = False) -> models.Connection:
    """所有写操作先锁定连接再读取双方，避免停止和部署依据过期快照同时入队。"""

    query = (
        select(models.Connection)
        .options(
            selectinload(models.Connection.endpoints).selectinload(models.ConnectionEndpoint.node),
        )
        .where(models.Connection.id == connection_id, models.Connection.protocol_type == CONNECTION_TYPE_GRE)
    )
    if writing:
        ensure_sqlite_transaction(db, immediate=True)
        query = query.with_for_update().execution_options(populate_existing=True)
    connection = db.scalar(query)
    if connection is None:
        raise HTTPException(status_code=404, detail="connection not found")
    return connection
