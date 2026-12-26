"""第三方 Looking Glass v1 的节点与只读异步查询。"""

from __future__ import annotations

import json

from fastapi import APIRouter, Depends, Response
from link42_common.connection_types import (
    LOOKING_GLASS_BIRD_PROTOCOL_DETAIL_TASK,
    LOOKING_GLASS_BIRD_PROTOCOLS_TASK,
    LOOKING_GLASS_BIRD_ROUTE_LOOKUP_TASK,
    LOOKING_GLASS_BIRD_ROUTES_BY_ORIGIN_AS_TASK,
    LOOKING_GLASS_PING_TASK,
    LOOKING_GLASS_TRACEROUTE_TASK,
)
from link42_common.time import utc_now
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import models, schemas
from ..api_errors import LOOKING_GLASS_API_PREFIX, api_error
from ..database import get_db
from ..looking_glass_access import (
    LOOKING_GLASS_BIRD_ROUTE_SCOPE,
    LOOKING_GLASS_NODE_READ_SCOPE,
    require_looking_glass_api_key,
    require_looking_glass_scope,
)
from ..looking_glass_permissions import authorize_query, bound_query_task
from ..looking_glass_queries import refresh_looking_glass_query_from_task
from ..looking_glass_requests import create_looking_glass_query_task
from ..looking_glass_views import (
    looking_glass_node_read,
    looking_glass_query_read,
    parse_node_ref,
)
from ..node_runtime import is_node_online
from ..task_lifecycle import fail_active_task

router = APIRouter(tags=["Looking Glass"])


@router.get(f"{LOOKING_GLASS_API_PREFIX}/nodes", response_model=schemas.LookingGlassNodeList)
def list_looking_glass_nodes(
    region: str | None = None,
    online: bool | None = None,
    limit: int = 100,
    cursor: str | None = None,
    api_key: models.IntegrationApiKey = Depends(require_looking_glass_api_key),
    db: Session = Depends(get_db),
) -> schemas.LookingGlassNodeList:
    """返回第三方 Looking Glass 可展示的节点信息列表。"""

    require_looking_glass_scope(api_key, LOOKING_GLASS_NODE_READ_SCOPE)
    limit = max(1, min(int(limit or 100), 500))
    cursor_id = 0
    if cursor:
        if not cursor.isascii() or not cursor.isdecimal() or len(cursor) > 19 or int(cursor) >= 2**63:
            raise api_error(400, "invalid_request", "分页游标无效")
        cursor_id = int(cursor)
    now = utc_now()
    # `online` is derived from the heartbeat timestamp and cannot be expressed
    # reliably as a simple SQL predicate. Scan ordered batches until we have
    # enough matching rows; limiting before filtering would make a sparse
    # region/status page appear empty even when later nodes match.
    filtered_nodes: list[models.Node] = []
    scan_cursor = cursor_id
    batch_size = min(500, max(limit + 1, 100))
    while len(filtered_nodes) <= limit:
        query = (
            select(models.Node)
            .where(models.Node.id > scan_cursor)
            .order_by(models.Node.id)
            .limit(batch_size)
        )
        if region is not None:
            query = query.where(models.Node.region == region)
        batch = list(db.scalars(query))
        if not batch:
            break
        scan_cursor = batch[-1].id
        for node in batch:
            node_online = is_node_online(node, now=now)
            if online is not None and node_online != online:
                continue
            filtered_nodes.append(node)
            if len(filtered_nodes) > limit:
                break
        if len(batch) < batch_size:
            break
    page_nodes = filtered_nodes[:limit]
    next_cursor = str(page_nodes[-1].id) if len(filtered_nodes) > limit and page_nodes else None
    return schemas.LookingGlassNodeList(
        items=[looking_glass_node_read(node, now=now) for node in page_nodes],
        next_cursor=next_cursor,
    )


@router.get(f"{LOOKING_GLASS_API_PREFIX}/nodes/{{node_ref_value}}", response_model=schemas.LookingGlassNodeRead)
def get_looking_glass_node(
    node_ref_value: str,
    api_key: models.IntegrationApiKey = Depends(require_looking_glass_api_key),
    db: Session = Depends(get_db),
) -> schemas.LookingGlassNodeRead:
    """返回第三方 Looking Glass 可展示的单个节点信息。"""

    require_looking_glass_scope(api_key, LOOKING_GLASS_NODE_READ_SCOPE)
    node_id = parse_node_ref(node_ref_value)
    node = db.get(models.Node, node_id)
    if node is None:
        raise api_error(404, "node_not_found", "节点不存在")
    return looking_glass_node_read(node)


@router.post(f"{LOOKING_GLASS_API_PREFIX}/nodes/{{node_ref_value}}/bird/routes:lookup", response_model=schemas.LookingGlassQueryRead)
def submit_looking_glass_bird_route_lookup(
    node_ref_value: str,
    payload: schemas.LookingGlassRouteLookupRequest,
    response: Response,
    api_key: models.IntegrationApiKey = Depends(require_looking_glass_api_key),
    db: Session = Depends(get_db),
) -> schemas.LookingGlassQueryRead:
    """提交 Looking Glass BIRD 路由查询任务，返回可轮询的 query_id。"""

    require_looking_glass_scope(api_key, LOOKING_GLASS_BIRD_ROUTE_SCOPE)
    normalized_ip = payload.ip
    return create_looking_glass_query_task(
        node_ref_value,
        response,
        api_key,
        db,
        "bird.route_lookup",
        LOOKING_GLASS_BIRD_ROUTE_LOOKUP_TASK,
        {"ip": normalized_ip},
        {"ip": payload.ip, "normalized_ip": normalized_ip},
        normalized_ip,
        "looking_glass.bird.route_lookup",
        "节点不支持 BIRD 路由查询",
    )


@router.post(f"{LOOKING_GLASS_API_PREFIX}/nodes/{{node_ref_value}}/bird/routes:lookup-origin-as", response_model=schemas.LookingGlassQueryRead)
def submit_looking_glass_bird_routes_by_origin_as(
    node_ref_value: str,
    payload: schemas.LookingGlassRoutesByOriginAsRequest,
    response: Response,
    api_key: models.IntegrationApiKey = Depends(require_looking_glass_api_key),
    db: Session = Depends(get_db),
) -> schemas.LookingGlassQueryRead:
    """提交 Looking Glass BIRD ASN 路由查询任务，返回可轮询的 query_id。"""

    require_looking_glass_scope(api_key, LOOKING_GLASS_BIRD_ROUTE_SCOPE)
    request_payload = {"asn": payload.asn}
    return create_looking_glass_query_task(
        node_ref_value,
        response,
        api_key,
        db,
        "bird.routes_by_origin_as",
        LOOKING_GLASS_BIRD_ROUTES_BY_ORIGIN_AS_TASK,
        request_payload,
        request_payload,
        str(payload.asn),
        "looking_glass.bird.routes_by_origin_as",
        "节点不支持 BIRD ASN 路由查询",
    )


@router.post(f"{LOOKING_GLASS_API_PREFIX}/nodes/{{node_ref_value}}/bird/protocols:lookup", response_model=schemas.LookingGlassQueryRead)
def submit_looking_glass_bird_protocols(
    node_ref_value: str,
    response: Response,
    api_key: models.IntegrationApiKey = Depends(require_looking_glass_api_key),
    db: Session = Depends(get_db),
) -> schemas.LookingGlassQueryRead:
    """提交 Looking Glass BIRD 协议列表查询任务，返回可轮询的 query_id。"""

    require_looking_glass_scope(api_key, LOOKING_GLASS_BIRD_ROUTE_SCOPE)
    return create_looking_glass_query_task(
        node_ref_value,
        response,
        api_key,
        db,
        "bird.protocols",
        LOOKING_GLASS_BIRD_PROTOCOLS_TASK,
        {},
        {},
        "bird.protocols",
        "looking_glass.bird.protocols",
        "节点不支持 BIRD 协议状态查询",
    )


@router.post(f"{LOOKING_GLASS_API_PREFIX}/nodes/{{node_ref_value}}/bird/protocols:lookup-detail", response_model=schemas.LookingGlassQueryRead)
def submit_looking_glass_bird_protocol_detail(
    node_ref_value: str,
    payload: schemas.LookingGlassProtocolDetailRequest,
    response: Response,
    api_key: models.IntegrationApiKey = Depends(require_looking_glass_api_key),
    db: Session = Depends(get_db),
) -> schemas.LookingGlassQueryRead:
    """提交 Looking Glass BIRD 单个协议详情查询任务，返回可轮询的 query_id。"""

    require_looking_glass_scope(api_key, LOOKING_GLASS_BIRD_ROUTE_SCOPE)
    request_payload = {"protocol_name": payload.protocol_name}
    return create_looking_glass_query_task(
        node_ref_value,
        response,
        api_key,
        db,
        "bird.protocol_detail",
        LOOKING_GLASS_BIRD_PROTOCOL_DETAIL_TASK,
        request_payload,
        request_payload,
        payload.protocol_name,
        "looking_glass.bird.protocols",
        "节点不支持 BIRD 协议详情查询",
    )


@router.post(f"{LOOKING_GLASS_API_PREFIX}/nodes/{{node_ref_value}}/ping", response_model=schemas.LookingGlassQueryRead)
def submit_looking_glass_ping(
    node_ref_value: str,
    payload: schemas.LookingGlassPingRequest,
    response: Response,
    api_key: models.IntegrationApiKey = Depends(require_looking_glass_api_key),
    db: Session = Depends(get_db),
) -> schemas.LookingGlassQueryRead:
    """提交 Looking Glass ping 查询任务，返回可轮询的 query_id。"""

    require_looking_glass_scope(api_key, LOOKING_GLASS_BIRD_ROUTE_SCOPE)
    request_payload = {
        "target": payload.target,
        "count": payload.count,
        "per_probe_timeout_seconds": payload.per_probe_timeout_seconds,
    }
    return create_looking_glass_query_task(
        node_ref_value,
        response,
        api_key,
        db,
        "ping",
        LOOKING_GLASS_PING_TASK,
        request_payload,
        request_payload,
        json.dumps(request_payload, ensure_ascii=False, sort_keys=True),
        "looking_glass.ping",
        "节点不支持 ping 查询",
    )


@router.post(f"{LOOKING_GLASS_API_PREFIX}/nodes/{{node_ref_value}}/traceroute", response_model=schemas.LookingGlassQueryRead)
def submit_looking_glass_traceroute(
    node_ref_value: str,
    payload: schemas.LookingGlassTracerouteRequest,
    response: Response,
    api_key: models.IntegrationApiKey = Depends(require_looking_glass_api_key),
    db: Session = Depends(get_db),
) -> schemas.LookingGlassQueryRead:
    """提交 Looking Glass traceroute 查询任务，返回可轮询的 query_id。"""

    require_looking_glass_scope(api_key, LOOKING_GLASS_BIRD_ROUTE_SCOPE)
    request_payload = {
        "target": payload.target,
        "max_hops": payload.max_hops,
        "wait_seconds": payload.wait_seconds,
        "queries": payload.queries,
    }
    return create_looking_glass_query_task(
        node_ref_value,
        response,
        api_key,
        db,
        "traceroute",
        LOOKING_GLASS_TRACEROUTE_TASK,
        request_payload,
        request_payload,
        json.dumps(request_payload, ensure_ascii=False, sort_keys=True),
        "looking_glass.traceroute",
        "节点不支持 traceroute 查询",
    )


@router.get(f"{LOOKING_GLASS_API_PREFIX}/queries/{{query_id}}", response_model=schemas.LookingGlassQueryRead)
def get_looking_glass_query(
    query_id: str,
    api_key: models.IntegrationApiKey = Depends(require_looking_glass_api_key),
    db: Session = Depends(get_db),
) -> schemas.LookingGlassQueryRead:
    """读取 Looking Glass 查询状态和原始结果。"""

    api_key = authorize_query(db, api_key)
    query_record = db.scalar(
        select(models.LookingGlassQuery).where(
            models.LookingGlassQuery.public_id == query_id,
            models.LookingGlassQuery.api_key_id == api_key.id,
        )
    )
    if query_record is None:
        raise api_error(404, "query_not_found", "查询不存在")
    now = utc_now()
    if query_record.expires_at and query_record.expires_at <= now:
        query_record.status = "expired"
        db.commit()
        raise api_error(410, "result_expired", "查询结果已过期")
    task = bound_query_task(query_record)
    if task is not None and task.status in {"pending", "running"}:
        deadline = task.deadline_at if task.status == "pending" else query_record.deadline_at
        if deadline and deadline <= now:
            if not fail_active_task(
                db, task, now, {"error_code": "query_timeout", "error": "query execution deadline expired"},
                expected_status=task.status,
            ):
                db.refresh(task)
                db.refresh(query_record)
    refresh_looking_glass_query_from_task(query_record, now=now)
    response = looking_glass_query_read(query_record)
    db.commit()
    return response
