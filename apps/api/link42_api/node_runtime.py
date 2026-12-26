"""节点心跳、版本与能力快照，按当前时间判定在线状态。"""

from __future__ import annotations

import logging
import re
from datetime import datetime, timedelta
from typing import Any, NamedTuple

from fastapi import HTTPException
from link42_common.connection_types import TASK_REQUIREMENTS
from link42_common.security import verify_token
from link42_common.time import utc_now
from link42_common.version import AGENT_PROTOCOL_VERSION
from sqlalchemy import Integer, bindparam, select, update
from sqlalchemy.orm import Session

from . import models, schemas
from .config import settings
from .database import ensure_sqlite_transaction
from .database_results import affected_rows
from .node_tasks import lock_node
from .revisions import node_revision
from .schemas.agent import AgentMetadata
from .upgrade_progress import observe_upgrade

logger = logging.getLogger(__name__)


def json_object(value: Any) -> dict[str, Any]:
    """将旧库/外部 JSON 字段安全规整为对象。"""

    return value if isinstance(value, dict) else {}


def _invalid_agent(node_id: int) -> HTTPException:
    logger.warning("Agent 鉴权失败 node_id=%s", node_id)
    return HTTPException(status_code=401, detail="invalid agent credentials")


def require_agent(db: Session, node_id: int, token: str) -> models.Node:
    """校验 Agent 身份，并返回对应节点。"""
    node = db.get(models.Node, node_id, populate_existing=True)
    if node is None or not verify_token(token, node.agent_token_hash):
        raise _invalid_agent(node_id)
    return node


class PollState(NamedTuple):
    node: models.Node
    has_running: bool
    has_pending_deadlines: bool


# 轮询的固定语句只构建一次。预读凭据时不解码平台和能力快照，队列非空才取候选页。
_AGENT_ID = bindparam("agent_node_id", type_=Integer)
_NODE_MATCH = models.Node.id == _AGENT_ID
_AUTHENTICATED_NODE = _NODE_MATCH & (models.Node.agent_token_hash == bindparam("verified_hash"))
_AGENT_TOKEN = select(models.Node.agent_token_hash).where(_NODE_MATCH)
_LOCKED_AGENT = (
    select(models.Node).where(_AUTHENTICATED_NODE).with_for_update().execution_options(populate_existing=True)
)
_NODE_TASKS = select(models.AgentTask.id).where(models.AgentTask.node_id == _AGENT_ID)
_PENDING = _NODE_TASKS.where(models.AgentTask.status == "pending")
_POLL_IDENTITY = select(models.Node.agent_token_hash, _PENDING.exists()).where(_NODE_MATCH)
_POLL_STATUS = (
    models.Node,
    _NODE_TASKS.where(models.AgentTask.status == "running").exists(),
    _PENDING.where(models.AgentTask.deadline_at.is_not(None)).exists(),
)
_POLL_HEARTBEAT = (
    update(models.Node)
    .where(_AUTHENTICATED_NODE)
    .values(status="online", last_seen_at=bindparam("poll_time"))
    .execution_options(synchronize_session=False, populate_existing=True)
)
_POLL_RETURNING = _POLL_HEARTBEAT.returning(*_POLL_STATUS)
_POLL_REFRESH = select(*_POLL_STATUS).where(_NODE_MATCH).execution_options(populate_existing=True)


def lock_authenticated_agent(db: Session, node_id: int, token: str) -> models.Node:
    """注册、心跳和回报先拒绝无效凭据，取得写锁后再按原身份读取节点。"""

    token_hash = db.scalar(_AGENT_TOKEN, {"agent_node_id": node_id})
    if token_hash is None or not verify_token(token, token_hash):
        raise _invalid_agent(node_id)
    ensure_sqlite_transaction(db, immediate=True)
    node = db.scalar(_LOCKED_AGENT, {"agent_node_id": node_id, "verified_hash": token_hash})
    if node is None:
        raise _invalid_agent(node_id)
    return node


def require_poll_identity(db: Session, node_id: int, token: str) -> tuple[str, bool]:
    """只返回已验证的令牌摘要及队列提示，最终领取必须复核两者。"""

    row = db.execute(_POLL_IDENTITY, {"agent_node_id": node_id}).one_or_none()
    if row is None or not verify_token(token, row[0]):
        raise _invalid_agent(node_id)
    return row[0], row[1]


def lock_poll_node(db: Session, node_id: int, token_hash: str) -> PollState:
    """以已验证的令牌写心跳，持锁读取当前节点状态和需要复查的队列。"""

    # 只探测有无截止时间。在取得写锁后再取当前时间，避免等待期间过期的任务被领取。
    params = {"agent_node_id": node_id, "verified_hash": token_hash, "poll_time": utc_now()}
    # SQLite 先获得写锁再读取队列。行锁数据库的单条语句可能沿用等待前的快照。
    dialect = db.get_bind().dialect
    if dialect.name == "sqlite" and dialect.update_returning:
        row = db.execute(_POLL_RETURNING, params).one_or_none()
    else:
        if affected_rows(db.execute(_POLL_HEARTBEAT, params)) != 1:
            raise _invalid_agent(node_id)
        row = db.execute(_POLL_REFRESH, {"agent_node_id": node_id}).one_or_none()
    if row is None:
        # 轮换令牌、退役或复用节点 ID 后，旧请求均不得领取任务或覆盖节点状态。
        raise _invalid_agent(node_id)
    return PollState(*row)


def is_node_online(node: models.Node, now: datetime | None = None) -> bool:
    """根据状态和最近心跳判断节点是否在线。"""

    if node.status != "online" or node.last_seen_at is None:
        return False
    current_time = now or utc_now()
    return current_time - node.last_seen_at <= timedelta(seconds=settings.agent_offline_after_seconds)


def refresh_node_runtime_status(node: models.Node, now: datetime | None = None) -> models.Node:
    """把心跳超时的节点标记为离线，避免前端看到过期在线状态。"""

    if node.status == "online" and not is_node_online(node, now=now):
        node.status = "offline"
    return node


def touch_node_heartbeat(node: models.Node, now: datetime | None = None) -> datetime:
    """统一更新 Agent 入口的在线状态和最近上报时间。"""

    current_time = now or utc_now()
    node.status = "online"
    node.last_seen_at = current_time
    return current_time


def node_runtime_status(node: models.Node, now: datetime | None = None) -> str:
    """计算节点当前展示状态，不修改数据库对象。"""

    if node.status == "online" and not is_node_online(node, now=now):
        return "offline"
    return node.status


def node_read_with_runtime_status(node: models.Node, now: datetime | None = None) -> schemas.NodeRead:
    """把节点转换为响应模型，并用实时心跳结果覆盖展示状态。"""

    result = schemas.NodeRead.model_validate(node)
    return result.model_copy(update={"status": node_runtime_status(node, now=now), "revision": node_revision(node)})


def parse_version(value: str | None) -> tuple[int, int, int]:
    """把 SemVer 前三段解析成可比较元组。"""

    if not value:
        return (0, 1, 0)
    parts = value.split("-", 1)[0].split("+", 1)[0].split(".")
    parsed: list[int] = []
    for part in parts[:3]:
        try:
            parsed.append(int(part))
        except ValueError:
            parsed.append(0)
    while len(parsed) < 3:
        parsed.append(0)
    return parsed[0], parsed[1], parsed[2]


def update_agent_metadata(
    node: models.Node,
    agent_version: str | None,
    protocol_version: int | None,
    capabilities: list[str] | None,
    platform: dict | None,
) -> None:
    """保存 Agent 上报的版本、能力和平台信息。"""

    previous_version = node.agent_version
    if agent_version:
        node.agent_version = agent_version
    if protocol_version is not None:
        node.agent_protocol_version = protocol_version
    # Agent 每次注册/心跳都会完整上报能力列表；空列表也必须覆盖旧值，
    # 否则 Agent 降级或插件卸载后主控仍会把任务派给已不存在的能力。
    if capabilities is not None:
        # 旧表中没有快照和空快照都表示为 []。未填任何版本但已提交能力的
        # 请求使用当前 v1 协议，记住这一点，避免下次省略字段时重新补齐能力。
        if node.agent_version is None and node.agent_protocol_version is None:
            node.agent_protocol_version = AGENT_PROTOCOL_VERSION
        node.agent_capabilities = sorted(set(capabilities))
        if "middleware.mimic" in set(capabilities):
            node.middleware_install_status = "mimic_ready"
        elif node.middleware_install_status == "mimic_ready":
            node.middleware_install_status = None
    if platform is not None:
        current_platform = dict(platform)
        current_platform.pop("agent_upgrade", None)
        if "middleware.mimic" in set(node.agent_capabilities or []):
            current_platform.pop("mimic_reboot_required", None)
        elif node.middleware_install_status == "mimic_reboot_required":
            current_platform["mimic_reboot_required"] = True
        platform = current_platform
        node.agent_platform = platform
    if node.agent_update_status in {None, "healthy"}:
        node.agent_update_status = "ok"
        node.agent_last_error = None
    if agent_version and previous_version and previous_version != agent_version:
        logger.info("Agent 版本变化 node_id=%s previous=%s current=%s", node.id, previous_version, agent_version)


def record_agent_metadata(db: Session, node: models.Node, payload: AgentMetadata) -> None:
    """旧 Agent 可省略字段。显式上报空快照时清除已有能力或平台数据。"""

    observe_upgrade(db, node, payload.agent_version, payload.platform.get("agent_upgrade"))
    update_agent_metadata(
        node,
        payload.agent_version,
        payload.protocol_version,
        payload.capabilities if "capabilities" in payload.model_fields_set else None,
        payload.platform if "platform" in payload.model_fields_set else None,
    )


def agent_satisfies_task(node: models.Node, task_type: str) -> bool:
    """判断节点当前 Agent 是否满足任务要求。"""

    requirement = TASK_REQUIREMENTS.get(task_type)
    if not requirement:
        return True
    minimum_version = requirement.get("min_agent_version")
    if isinstance(minimum_version, str) and parse_version(node.agent_version) < parse_version(minimum_version):
        return False
    capabilities = set(node.agent_capabilities or [])
    # 尚未注册过的旧节点没有能力快照，保留第一版 WireGuard 兼容默认值；
    # 已注册 Agent 即使上报空列表也必须按空列表处理。
    if node.agent_version is None and node.agent_protocol_version is None and not capabilities:
        capabilities.update({"wireguard", "wg_quick_import"})
    return all(capability in capabilities for capability in requirement.get("capabilities", []))


def node_uses_openwrt_uci(node: models.Node | None) -> bool:
    """判断节点是否使用 OpenWrt UCI WireGuard 后端。"""

    if node is None:
        return False
    platform = json_object(node.agent_platform)
    capabilities = set(node.agent_capabilities or [])
    return platform.get("service_manager") == "openwrt-uci" or "service:openwrt-uci" in capabilities


def parse_kernel_major_minor(value: object) -> tuple[int, int]:
    """读取内核的主次版本，拒绝异常长度的版本号。"""

    match = re.match(r"([0-9]{1,5})\.([0-9]{1,5})(?![0-9])", str(value or ""))
    if not match:
        return (0, 0)
    return int(match.group(1)), int(match.group(2))


def node_supports_mimic_platform(node: models.Node) -> tuple[bool, str | None]:
    """入队和领取使用相同的平台、服务管理器与内核检查。"""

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


def require_task_supported(node: models.Node, task_type: str) -> None:
    """创建任务前校验 Agent 版本和能力。"""

    if not agent_satisfies_task(node, task_type):
        logger.warning(
            "Agent 不支持任务 node_id=%s task_type=%s agent_version=%s capabilities=%s",
            node.id,
            task_type,
            node.agent_version,
            node.agent_capabilities,
        )
        raise HTTPException(status_code=409, detail=f"agent does not support task: {task_type}")


def require_online_node(db: Session, node_id: int, *, writing: bool = False) -> models.Node:
    """读取节点并要求 Agent 当前在线，否则返回可展示的业务错误。"""

    node = lock_node(db, node_id) if writing else db.get(models.Node, node_id)
    if node is None:
        raise HTTPException(status_code=404, detail="node not found")
    if node_runtime_status(node) != "online":
        raise HTTPException(status_code=409, detail="agent is offline")
    return node
