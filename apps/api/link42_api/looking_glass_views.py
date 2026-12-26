"""第三方节点与查询的公开字段，不泄露内部任务 ID。"""

from __future__ import annotations

import hashlib
import re
import secrets
from datetime import datetime

from . import models, schemas
from .api_errors import api_error
from .node_runtime import is_node_online
from .schemas.validation import parse_url_id


def parse_node_ref(node_ref: str) -> int:
    """解析第三方 API 使用的节点引用。"""

    match = re.fullmatch(r"node_([0-9]{1,19})", node_ref.strip())
    if not match:
        raise api_error(404, "node_not_found", "节点不存在")
    try:
        return parse_url_id(match.group(1))
    except ValueError as exc:
        raise api_error(404, "node_not_found", "节点不存在") from exc


def node_ref(node_id: int) -> str:
    """生成第三方 API 使用的节点引用。"""

    return f"node_{node_id}"


def node_supports_bird_route_lookup(node: models.Node) -> bool:
    """判断节点 Agent 是否上报 Looking Glass BIRD 查询能力。"""

    capabilities = set(node.agent_capabilities or [])
    return "looking_glass.bird.route_lookup" in capabilities


def node_supports_bird_routes_by_origin_as(node: models.Node) -> bool:
    """判断节点 Agent 是否上报 Looking Glass BIRD ASN 路由查询能力。"""

    capabilities = set(node.agent_capabilities or [])
    return "looking_glass.bird.routes_by_origin_as" in capabilities


def node_supports_bird_protocols(node: models.Node) -> bool:
    """判断节点 Agent 是否上报 Looking Glass BIRD 协议查询能力。"""

    capabilities = set(node.agent_capabilities or [])
    return "looking_glass.bird.protocols" in capabilities


def node_supports_looking_glass_ping(node: models.Node) -> bool:
    """判断节点 Agent 是否上报 Looking Glass ping 查询能力。"""

    capabilities = set(node.agent_capabilities or [])
    return "looking_glass.ping" in capabilities


def node_supports_looking_glass_traceroute(node: models.Node) -> bool:
    """判断节点 Agent 是否上报 Looking Glass traceroute 查询能力。"""

    capabilities = set(node.agent_capabilities or [])
    return "looking_glass.traceroute" in capabilities


def looking_glass_node_read(node: models.Node, now: datetime | None = None) -> schemas.LookingGlassNodeRead:
    """把内部节点模型转换成第三方 Looking Glass 可读取的节点信息。"""

    online = is_node_online(node, now=now)
    capabilities = set(node.agent_capabilities or [])
    return schemas.LookingGlassNodeRead(
        node_ref=node_ref(node.id),
        name=node.name,
        region=node.region,
        online=online,
        last_seen_at=node.last_seen_at,
        ips=schemas.LookingGlassNodeIps(
            management_ip=node.management_ip,
            public_ip=node.public_ip,
            endpoint_ips=node.endpoint_ips or [],
        ),
        capabilities=schemas.LookingGlassNodeCapabilities(
            bird=bool(
                {
                    "bird",
                    "looking_glass.bird.route_lookup",
                    "looking_glass.bird.routes_by_origin_as",
                    "looking_glass.bird.protocols",
                }
                & capabilities
            ),
            bird_route_lookup=node_supports_bird_route_lookup(node),
            bird_routes_by_origin_as=node_supports_bird_routes_by_origin_as(node),
            bird_protocols=node_supports_bird_protocols(node),
            ping=node_supports_looking_glass_ping(node),
            traceroute=node_supports_looking_glass_traceroute(node),
        ),
    )


def looking_glass_query_public_id() -> str:
    """生成不暴露内部自增 ID 的 Looking Glass 查询 ID。"""

    return f"lgq_{secrets.token_urlsafe(18)}"


def looking_glass_request_fingerprint(api_key_id: int, node_id: int, operation: str, normalized_ip: str) -> str:
    """生成短时间复用查询结果所需的请求指纹。"""

    raw = f"{api_key_id}:{node_id}:{operation}:{normalized_ip}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def looking_glass_query_read(query: models.LookingGlassQuery) -> schemas.LookingGlassQueryRead:
    """把 Looking Glass 查询模型转换成第三方 API 响应。"""

    error = None
    if query.error_code or query.error_message:
        error = schemas.LookingGlassQueryError(
            code=query.error_code or "query_failed",
            message=query.error_message or "查询失败",
        )
    return schemas.LookingGlassQueryRead(
        query_id=query.public_id,
        status=query.status,
        node_ref=node_ref(query.node_id),
        operation=query.operation,
        request=query.request or {},
        created_at=query.created_at,
        started_at=query.started_at,
        finished_at=query.finished_at,
        deadline_at=query.deadline_at,
        expires_at=query.expires_at,
        result=None if query.error_code == "query_task_mismatch" else query.result,
        error=error,
    )
