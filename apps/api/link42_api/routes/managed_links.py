"""按操作端方向管理 WireGuard 双端连接。"""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, HTTPException
from link42_common.connection_types import WIREGUARD_FILE_GUARD, WIREGUARD_SAFE_RENAME, WIREGUARD_TASKS
from sqlalchemy.orm import Session

from .. import models, schemas
from ..connection_cleanup import track_cleanup
from ..connection_state import set_extra_value
from ..database import ensure_sqlite_transaction, get_db
from ..import_candidates import mark_import_candidate_available_for_interface
from ..interface_lifecycle import (
    active_interface_name,
    ensure_unique_interface_name,
    record_rename,
    require_not_stopping,
)
from ..managed_deployment import (
    endpoint_points_to_node,
    enqueue_managed_deployment,
    generate_preshared_key,
    generate_wireguard_keypair,
    get_replace_interface,
    require_managed_link_endpoints,
    resolve_direct_ports,
)
from ..middleware_deployment import (
    enqueue_middleware_cleanup_tasks,
    enqueue_middleware_stops,
    resume_middleware_cleanup,
)
from ..monitoring import delete_link_monitors_where
from ..node_runtime import require_online_node
from ..revisions import HttpResponse, RevisionHeader, check_revision, set_revision, wireguard_revision
from ..schemas.validation import PathId
from ..task_queue import cancel_pending_config_tasks, find_config_task
from ..wireguard_ownership import legacy_rename_supported
from ..wireguard_configs import (
    get_managed_link_bundle,
    get_unique_peer,
    should_delete_node_config_file,
    validate_wireguard_ipv6_mtu,
)
from ..wireguard_middleware import (
    apply_middleware_to_peers,
    managed_endpoint,
    managed_link_view,
    middleware_task_payloads,
    normalize_middleware_config,
    oriented_middleware,
    reverse_middleware,
    store_link_settings,
    validate_udp2raw_port_conflicts,
)
from ..wireguard_tasks import (
    _after,
    cancel_draft_interface_change_plans,
    cancel_pending_interface_deployment_tasks,
    enqueue_interface_task_once,
    enqueue_interface_task_once_with_task,
    middleware_deployment_types,
    queue_interface_stop,
    queue_replace_interface,
    release_observation,
    require_stopped_for_delete,
)
from ..write_conflicts import commit_unique_or_conflict, flush_unique_or_conflict

router = APIRouter(tags=["WireGuard 双端"])
logger = logging.getLogger(__name__)


@router.post("/api/nodes/{node_id}/wireguard/managed-links", response_model=schemas.ManagedLinkCreateResult)
def create_managed_link(
    node_id: PathId,
    payload: schemas.ManagedLinkCreate,
    db: Session = Depends(get_db),
    revision: RevisionHeader = None,
) -> schemas.ManagedLinkCreateResult:
    """在两个受管节点之间创建点对点 WireGuard 连接期望状态。"""

    if node_id == payload.peer_node_id:
        raise HTTPException(status_code=400, detail="peer node must be different")
    validate_wireguard_ipv6_mtu(payload.mtu, payload.local_tunnel_ips, payload.peer_tunnel_ips)

    # 两端都锁定后再检查导入记录，防止另一请求已经接管该记录或复用接口名称。
    nodes = {
        identifier: require_online_node(db, identifier, writing=True)
        for identifier in sorted((node_id, payload.peer_node_id))
    }
    local_node, peer_node = nodes[node_id], nodes[payload.peer_node_id]
    replace_local = get_replace_interface(db, payload.replace_local_interface_id, node_id)
    replace_peer = get_replace_interface(db, payload.replace_peer_interface_id, payload.peer_node_id)
    if revision is not None:
        current = ".".join(wireguard_revision(item) if item else "-" for item in (replace_local, replace_peer))
        check_revision(revision, current)
    replace_local_peer = get_unique_peer(replace_local.id, db) if replace_local else None
    replace_peer_peer = get_unique_peer(replace_peer.id, db) if replace_peer else None
    if replace_local_peer and not endpoint_points_to_node(replace_local_peer.endpoint_host, peer_node) and not payload.force_endpoint_mismatch:
        raise HTTPException(status_code=409, detail="local imported endpoint does not point to peer node")
    if replace_peer_peer and not endpoint_points_to_node(replace_peer_peer.endpoint_host, local_node) and not payload.force_endpoint_mismatch:
        raise HTTPException(status_code=409, detail="peer imported endpoint does not point to local node")
    middleware = normalize_middleware_config(payload.udp2raw, payload.mimic)
    validate_udp2raw_port_conflicts(middleware, payload.local_listen_port, payload.peer_listen_port)
    local_endpoint, peer_endpoint = require_managed_link_endpoints(
        local_node,
        peer_node,
        payload.local_endpoint_host,
        payload.peer_endpoint_host,
        middleware,
    )

    payload = resolve_direct_ports(db, payload, local_node.id, peer_node.id, replace_local, replace_peer)
    peer_interface_name = payload.peer_interface_name or payload.local_interface_name
    ensure_unique_interface_name(
        db,
        node_id,
        payload.local_interface_name,
        exclude_interface_id=replace_local.id if replace_local else None,
    )
    ensure_unique_interface_name(
        db,
        payload.peer_node_id,
        peer_interface_name,
        exclude_interface_id=replace_peer.id if replace_peer else None,
    )

    local_private_key, local_public_key = generate_wireguard_keypair()
    peer_private_key, peer_public_key = generate_wireguard_keypair()
    preshared_key = generate_preshared_key()

    local_interface = models.WireGuardInterface(
        node_id=node_id,
        name=payload.local_interface_name,
        tunnel_ips=payload.local_tunnel_ips,
        listen_port=payload.local_listen_port,
        private_key_ref="local-db",
        private_key_value=local_private_key,
        public_key=local_public_key,
        mtu=payload.mtu,
        table_name=payload.table_name,
        source="managed-node",
        managed=True,
        runtime_status="starting",
        extras={"node_config_owned": False},
    )
    peer_interface = models.WireGuardInterface(
        node_id=payload.peer_node_id,
        name=peer_interface_name,
        tunnel_ips=payload.peer_tunnel_ips,
        listen_port=payload.peer_listen_port,
        private_key_ref="local-db",
        private_key_value=peer_private_key,
        public_key=peer_public_key,
        mtu=payload.mtu,
        table_name=payload.table_name,
        source="managed-node",
        managed=True,
        runtime_status="starting",
        extras={"node_config_owned": False},
    )
    # 仅旧版异名替换需要独立清理任务。同名替换交给 apply 的文件备份及恢复机制。
    cleanup_by_node: dict[int, int] = {}
    for replaced, target in ((replace_local, local_interface), (replace_peer, peer_interface)):
        if replaced is None:
            continue
        capabilities = set(nodes[target.node_id].agent_capabilities or [])
        guarded = WIREGUARD_FILE_GUARD in capabilities
        rename = replaced.name != target.name
        legacy = rename and legacy_rename_supported(nodes[target.node_id])
        if guarded and not replaced.deployed_config:
            raise HTTPException(status_code=409, detail="import source has changed or is missing")
        if not rename or legacy or (guarded and WIREGUARD_SAFE_RENAME in capabilities):
            target.deployed_config = replaced.deployed_config
            if guarded or legacy:
                set_extra_value(target, "replacing_import", True)
            if legacy:
                set_extra_value(target, "legacy_replacement", True)
            if rename:
                set_extra_value(target, "previous_interface_name", replaced.name)
            release_observation(db, replaced)
        elif guarded:
            raise HTTPException(status_code=409, detail="agent no longer supports WireGuard file checks")
        else:
            cleanup_by_node[replaced.node_id] = queue_replace_interface(db, replaced).id
    if replace_local or replace_peer:
        db.flush()
    db.add_all([local_interface, peer_interface])
    flush_unique_or_conflict(db, "interface name already exists on node")
    # 双端共用一个与自增主键无关的实例名，避免复用已删连接的中间层服务。
    instance = f"link42-{local_interface.extras['config_instance']}"
    for interface in (local_interface, peer_interface):
        set_extra_value(interface, "middleware_instance", instance)
    local_peer = models.WireGuardPeer(
        interface=local_interface,
        peer_node_id=payload.peer_node_id,
        peer_interface_id=peer_interface.id,
        name=peer_node.name,
        public_key=peer_public_key,
        preshared_key_ref="local-db",
        preshared_key_value=preshared_key,
        allowed_ips=payload.local_allowed_ips or payload.peer_tunnel_ips,
        persistent_keepalive=payload.persistent_keepalive,
        source="managed-node",
    )
    peer_peer = models.WireGuardPeer(
        interface=peer_interface,
        peer_node_id=node_id,
        peer_interface_id=local_interface.id,
        name=local_node.name,
        public_key=local_public_key,
        preshared_key_ref="local-db",
        preshared_key_value=preshared_key,
        allowed_ips=payload.peer_allowed_ips or payload.local_tunnel_ips,
        persistent_keepalive=payload.persistent_keepalive,
        source="managed-node",
    )
    set_extra_value(local_interface, "custom_config", payload.local_interface_custom_config)
    set_extra_value(peer_interface, "custom_config", payload.peer_interface_custom_config)
    set_extra_value(local_peer, "custom_config", payload.local_peer_custom_config)
    set_extra_value(peer_peer, "custom_config", payload.peer_peer_custom_config)
    store_link_settings(local_interface, middleware, local_endpoint, payload.local_endpoint_port)
    store_link_settings(peer_interface, reverse_middleware(middleware), peer_endpoint, payload.peer_endpoint_port)
    apply_middleware_to_peers(
        middleware,
        local_interface,
        peer_interface,
        local_peer,
        peer_peer,
        local_endpoint,
        peer_endpoint,
        payload.local_endpoint_port,
        payload.peer_endpoint_port,
    )
    db.add_all([local_peer, peer_peer])
    flush_unique_or_conflict(db, "wireguard peer already exists")
    enqueue_managed_deployment(
        db, middleware, local_interface, peer_interface, local_endpoint, peer_endpoint,
        payload.local_endpoint_port, payload.peer_endpoint_port, cleanup_by_node,
    )
    commit_unique_or_conflict(db, "interface name already exists on node")
    db.refresh(local_interface)
    db.refresh(peer_interface)
    logger.info(
        "创建受管连接 local_node_id=%s local_interface_id=%s peer_node_id=%s peer_interface_id=%s middleware=%s",
        local_interface.node_id,
        local_interface.id,
        peer_interface.node_id,
        peer_interface.id,
        (middleware or {}).get("type"),
    )
    return schemas.ManagedLinkCreateResult(
        local_interface=schemas.InterfaceRead.model_validate(local_interface),
        peer_interface=schemas.InterfaceRead.model_validate(peer_interface),
    )


@router.get("/api/wireguard/configs/{interface_id}/managed-link", response_model=schemas.ManagedLinkRead)
def get_managed_link(
    interface_id: PathId, db: Session = Depends(get_db), response: HttpResponse = None,
) -> dict[str, object]:
    """读取受管节点连接的双端配置。"""

    ensure_sqlite_transaction(db)
    local_interface, peer_interface, local_peer, peer_peer = get_managed_link_bundle(db, interface_id)
    if response is not None:
        set_revision(response, wireguard_revision(local_interface, peer_interface))
    return managed_link_view(db, local_interface, peer_interface, local_peer, peer_peer)


@router.patch("/api/wireguard/configs/{interface_id}/managed-link", response_model=schemas.ManagedLinkRead)
def update_managed_link(
    interface_id: PathId,
    payload: schemas.ManagedLinkUpdate,
    db: Session = Depends(get_db),
    revision: RevisionHeader = None,
    response: HttpResponse = None,
) -> dict[str, object]:
    """编辑受管节点连接，并直接下发双方配置。"""

    validate_wireguard_ipv6_mtu(payload.mtu, payload.local_tunnel_ips, payload.peer_tunnel_ips)
    local_interface, peer_interface, local_peer, peer_peer = get_managed_link_bundle(db, interface_id, writing=True)
    if revision is not None:
        check_revision(revision, wireguard_revision(local_interface, peer_interface))
    for interface in (local_interface, peer_interface):
        if interface.runtime_status == "stopping":
            require_not_stopping(db, interface)
    old_middleware = oriented_middleware(db, local_interface, peer_interface)
    nodes = {
        identifier: require_online_node(db, identifier, writing=True)
        for identifier in sorted((local_interface.node_id, peer_interface.node_id))
    }
    local_node, peer_node = nodes[local_interface.node_id], nodes[peer_interface.node_id]
    middleware = normalize_middleware_config(payload.udp2raw, payload.mimic, old_middleware)
    validate_udp2raw_port_conflicts(middleware, payload.local_listen_port, payload.peer_listen_port)
    local_endpoint, peer_endpoint = require_managed_link_endpoints(
        local_node,
        peer_node,
        payload.local_endpoint_host,
        payload.peer_endpoint_host,
        middleware,
    )
    payload = resolve_direct_ports(db, payload, local_node.id, peer_node.id, local_interface, peer_interface)
    ensure_unique_interface_name(db, local_interface.node_id, payload.local_interface_name, local_interface.id)
    ensure_unique_interface_name(db, peer_interface.node_id, payload.peer_interface_name, peer_interface.id)

    record_rename(db, local_interface, payload.local_interface_name)
    record_rename(db, peer_interface, payload.peer_interface_name)
    local_interface.name = payload.local_interface_name
    local_interface.tunnel_ips = payload.local_tunnel_ips
    local_interface.listen_port = payload.local_listen_port
    local_interface.mtu = payload.mtu
    local_interface.table_name = payload.table_name
    local_interface.managed = True
    local_interface.source = "managed-node"
    peer_interface.name = payload.peer_interface_name
    peer_interface.tunnel_ips = payload.peer_tunnel_ips
    peer_interface.listen_port = payload.peer_listen_port
    peer_interface.mtu = payload.mtu
    peer_interface.table_name = payload.table_name
    peer_interface.managed = True
    peer_interface.source = "managed-node"

    local_peer.allowed_ips = payload.local_allowed_ips or payload.peer_tunnel_ips
    local_peer.persistent_keepalive = payload.persistent_keepalive
    local_peer.source = "managed-node"
    peer_peer.allowed_ips = payload.peer_allowed_ips or payload.local_tunnel_ips
    peer_peer.persistent_keepalive = payload.persistent_keepalive
    peer_peer.source = "managed-node"
    set_extra_value(local_interface, "custom_config", payload.local_interface_custom_config)
    set_extra_value(peer_interface, "custom_config", payload.peer_interface_custom_config)
    set_extra_value(local_peer, "custom_config", payload.local_peer_custom_config)
    set_extra_value(peer_peer, "custom_config", payload.peer_peer_custom_config)
    store_link_settings(local_interface, middleware, local_endpoint, payload.local_endpoint_port)
    store_link_settings(peer_interface, reverse_middleware(middleware), peer_endpoint, payload.peer_endpoint_port)
    apply_middleware_to_peers(
        middleware,
        local_interface,
        peer_interface,
        local_peer,
        peer_peer,
        local_endpoint,
        peer_endpoint,
        payload.local_endpoint_port,
        payload.peer_endpoint_port,
    )

    cleanup_by_node = enqueue_middleware_cleanup_tasks(db, old_middleware, middleware, local_interface, peer_interface)
    enqueue_managed_deployment(
        db, middleware, local_interface, peer_interface, local_endpoint, peer_endpoint,
        payload.local_endpoint_port, payload.peer_endpoint_port, cleanup_by_node,
    )
    flush_unique_or_conflict(db, "interface name already exists on node")
    view = managed_link_view(db, local_interface, peer_interface, local_peer, peer_peer)
    if response is not None:
        # 响应体和版本来自同一写事务。避免提交后重新读取别的管理员刚写入的配置。
        view = schemas.ManagedLinkRead.model_validate(view).model_dump()
        set_revision(response, wireguard_revision(local_interface, peer_interface))
    db.commit()
    logger.info(
        "更新受管连接 local_interface_id=%s peer_interface_id=%s middleware=%s",
        local_interface.id,
        peer_interface.id,
        (middleware or {}).get("type"),
    )
    return view


@router.post("/api/wireguard/configs/{interface_id}/managed-link/start", response_model=schemas.ManagedLinkRead)
def start_managed_link(
    interface_id: PathId, db: Session = Depends(get_db), revision: RevisionHeader = None,
) -> dict[str, object]:
    """同时启动受管连接双方。"""

    local_interface, peer_interface, local_peer, peer_peer = get_managed_link_bundle(db, interface_id, writing=True)
    if revision is not None:
        check_revision(revision, wireguard_revision(local_interface, peer_interface))
    require_online_node(db, local_interface.node_id)
    require_online_node(db, peer_interface.node_id)
    middleware = oriented_middleware(db, local_interface, peer_interface)
    restart = set()
    redeploy = set()
    for interface in (local_interface, peer_interface):
        require_not_stopping(db, interface)
        if interface.runtime_status in {"running", "starting"}:
            continue
        latest = find_config_task(
            db, interface, [WIREGUARD_TASKS.apply_config], ["pending", "running", "succeeded", "failed", "cancelled"],
        )
        if (latest is not None and latest.status in {"cancelled", "failed"}) or (
            (latest is None or latest.status == "succeeded") and (interface.extras or {}).get("node_config_owned") is False
        ):
            # 上次部署中断时，节点可能没有文件，或仍保留旧端口和代理配置。
            redeploy.add(interface.node_id)
        elif latest is None or latest.status == "succeeded":
            restart.add(interface.node_id)
    if redeploy:
        cleanup = {}
        for interface in (local_interface, peer_interface):
            if interface.node_id in redeploy:
                tail = resume_middleware_cleanup(db, interface)
                if tail is not None:
                    cleanup[interface.node_id] = tail
        local_host, local_port = managed_endpoint(local_interface, peer_peer, middleware, "local")
        peer_host, peer_port = managed_endpoint(peer_interface, local_peer, middleware, "peer")
        enqueue_managed_deployment(
            db, middleware, local_interface, peer_interface, local_host, peer_host,
            local_port, peer_port, cleanup, only_nodes=redeploy,
        )

    before_start = {}
    for interface, task_type, task_payload in middleware_task_payloads(middleware, local_interface, peer_interface, "start"):
        if interface.node_id in restart:
            _, task = enqueue_interface_task_once_with_task(db, interface, task_type, task_payload)
            before_start[interface.id] = task.id
    for interface in (local_interface, peer_interface):
        if interface.node_id in restart:
            if enqueue_interface_task_once(db, interface, WIREGUARD_TASKS.start, _after(before_start.get(interface.id))):
                interface.runtime_status = "starting"
    db.commit()
    return managed_link_view(db, local_interface, peer_interface, local_peer, peer_peer)


@router.post("/api/wireguard/configs/{interface_id}/managed-link/stop", response_model=schemas.ManagedLinkRead)
def stop_managed_link(
    interface_id: PathId, db: Session = Depends(get_db), revision: RevisionHeader = None,
) -> dict[str, object]:
    """同时断开受管连接双方。"""

    local_interface, peer_interface, local_peer, peer_peer = get_managed_link_bundle(db, interface_id, writing=True)
    if revision is not None:
        check_revision(revision, wireguard_revision(local_interface, peer_interface))
    require_online_node(db, local_interface.node_id)
    require_online_node(db, peer_interface.node_id)
    middleware = oriented_middleware(db, local_interface, peer_interface)
    for interface in (local_interface, peer_interface):
        queue_interface_stop(db, interface)
    enqueue_middleware_stops(db, middleware, local_interface, peer_interface)
    db.commit()
    return managed_link_view(db, local_interface, peer_interface, local_peer, peer_peer)


@router.delete("/api/wireguard/configs/{interface_id}/managed-link")
def delete_managed_link(
    interface_id: PathId,
    db: Session = Depends(get_db),
    delete_node_config: bool = False,
    revision: RevisionHeader = None,
) -> dict[str, str]:
    """同时删除受管连接双方；必须先断开双方接口。"""

    local_interface, peer_interface, local_peer, peer_peer = get_managed_link_bundle(db, interface_id, writing=True)
    if revision is not None:
        check_revision(revision, wireguard_revision(local_interface, peer_interface))
    require_online_node(db, local_interface.node_id)
    require_online_node(db, peer_interface.node_id)
    for interface in (local_interface, peer_interface):
        require_stopped_for_delete(db, interface)
    middleware = oriented_middleware(db, local_interface, peer_interface)
    prerequisites = {}
    if delete_node_config:
        prerequisites = enqueue_middleware_cleanup_tasks(db, middleware, None, local_interface, peer_interface)
    for interface in (local_interface, peer_interface):
        cancel_pending_interface_deployment_tasks(db, interface)
        if middleware and not delete_node_config:
            cancel_pending_config_tasks(
                db, interface, middleware_deployment_types(middleware["type"]), "managed link deleted",
            )
        mark_import_candidate_available_for_interface(db, interface, remove=delete_node_config)
        tail = prerequisites.get(interface.node_id)
        if delete_node_config and should_delete_node_config_file(interface):
            _, task = enqueue_interface_task_once_with_task(
                db, interface, WIREGUARD_TASKS.delete_config,
                {"interface_name": active_interface_name(interface), **_after(tail)},
            )
            tail = task.id
        track_cleanup(db, interface, tail)

    delete_link_monitors_where(
        db,
        models.LinkMonitor.interface_id.in_([local_interface.id, peer_interface.id]),
    )

    # 双向 Peer 通过 peer_interface_id 交叉引用双方接口。先删除并 flush Peer，
    # 避免删除首个接口后，加载第二个接口的监测关系触发自动 flush 和外键失败。
    local_interface.peers.remove(local_peer)
    peer_interface.peers.remove(peer_peer)
    db.flush()
    for interface in [local_interface, peer_interface]:
        cancel_draft_interface_change_plans(db, interface.id)
        db.delete(interface)
    db.commit()
    return {"status": "deleted"}
