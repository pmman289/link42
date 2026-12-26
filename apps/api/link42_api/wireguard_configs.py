"""WireGuard 配置、唯一 Peer 和确认前的归属检查。"""

from __future__ import annotations

import ipaddress

from fastapi import HTTPException, Response
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from . import models, schemas
from .connection_state import set_extra_value
from .database import ensure_sqlite_transaction
from .interface_lifecycle import owns_wireguard_config
from .monitoring import MonitorSummaries, load_monitor_summaries
from .node_runtime import require_online_node
from .revisions import check_revision, set_revision, wireguard_revision
from .wireguard_plans import require_individual_config
from .wireguard_service import CLEARED_SECRET_REF
from .write_conflicts import flush_unique_or_conflict


def validate_wireguard_ipv6_mtu(mtu: int | None, *tunnel_ip_groups: list[str]) -> None:
    """拒绝会让 Linux 注销接口 IPv6 能力的过小 WireGuard MTU。"""

    if mtu is None or mtu >= 1280:
        return
    for tunnel_ips in tunnel_ip_groups:
        if any(ipaddress.ip_interface(value).version == 6 for value in tunnel_ips):
            raise HTTPException(status_code=400, detail="IPv6 WireGuard MTU must be at least 1280")


def imported_secret_ref(value: str | None) -> str | None:
    """为导入配置生成密钥引用。"""

    if not value:
        return None
    return "imported-local-db"


def get_wireguard_config_or_404(config_id: int, db: Session, *, writing: bool = False) -> models.WireGuardInterface:
    """按配置 ID 读取 WireGuard 配置，不存在时返回 404。"""

    if writing:
        ensure_sqlite_transaction(db, immediate=True)
    config = db.get(models.WireGuardInterface, config_id, populate_existing=writing, with_for_update=writing)
    if config is None:
        raise HTTPException(status_code=404, detail="wireguard config not found")
    return config


def interface_read(
    db: Session, interface: models.WireGuardInterface, summaries: MonitorSummaries | None = None,
) -> schemas.InterfaceRead:
    """把 WireGuard 配置转成带监测摘要的响应。"""

    result = schemas.InterfaceRead.model_validate(interface)
    result.revision = wireguard_revision(interface)
    result.node_config_owned = owns_wireguard_config(interface)
    if summaries is None:
        summaries = load_monitor_summaries(db, interface_ids=[interface.id])
    result.monitor_summary = summaries.interfaces.get(interface.id)
    return result


def apply_peer_fields(peer: models.WireGuardPeer, payload: schemas.PeerCreate) -> None:
    """新建和编辑使用相同的对端字段，空密钥仅在编辑时保留原值。"""

    peer.name = payload.name
    peer.public_key = payload.public_key
    if payload.preshared_key:
        peer.preshared_key_ref = "local-db"
        peer.preshared_key_value = payload.preshared_key
    elif payload.clear_preshared_key or peer.id is None:
        peer.preshared_key_ref = CLEARED_SECRET_REF
        peer.preshared_key_value = None
    peer.endpoint_host = payload.endpoint_host
    peer.endpoint_port = payload.endpoint_port
    peer.allowed_ips = payload.allowed_ips
    peer.persistent_keepalive = payload.persistent_keepalive
    peer.enabled = True
    set_extra_value(peer, "custom_config", payload.peer_custom_config)


def set_unique_peer(
    config_id: int,
    payload: schemas.PeerCreate,
    db: Session,
    *,
    revision: str | None = None,
    response: Response | None = None,
) -> models.WireGuardPeer | schemas.PeerRead:
    """保存唯一对端，兼容缺少唯一约束的旧库。"""

    config = get_wireguard_config_or_404(config_id, db, writing=True)
    if revision is not None:
        check_revision(revision, wireguard_revision(config))
    require_individual_config(config)
    require_online_node(db, config.node_id)
    existing_peers = list(
        db.scalars(
            select(models.WireGuardPeer)
            .where(models.WireGuardPeer.interface_id == config_id)
            .order_by(models.WireGuardPeer.id)
        )
    )
    peer = existing_peers[0] if existing_peers else models.WireGuardPeer(interface_id=config_id)
    apply_peer_fields(peer, payload)
    for duplicate in existing_peers[1:]:
        db.delete(duplicate)
    db.add(peer)
    flush_unique_or_conflict(db, "wireguard peer already exists")
    result = schemas.PeerRead.model_validate(peer) if response is not None else peer
    if response is not None:
        db.expire(config, ["peers"])
        set_revision(response, wireguard_revision(config))
    db.commit()
    return result


def get_unique_peer(config_id: int, db: Session) -> models.WireGuardPeer | None:
    """按稳定顺序读取唯一对端，查询时不修改历史数据或提交会话。"""

    get_wireguard_config_or_404(config_id, db)
    return db.scalar(
        select(models.WireGuardPeer)
        .where(models.WireGuardPeer.interface_id == config_id)
        .order_by(models.WireGuardPeer.id)
        .limit(1)
    )


def should_delete_node_config_file(interface: models.WireGuardInterface) -> bool:
    """判断删除 Link42 配置时是否应同步删除节点上的 wg-quick 文件。"""

    return owns_wireguard_config(interface)


def get_managed_link_bundle(
    db: Session,
    interface_id: int,
    *,
    writing: bool = False,
) -> tuple[models.WireGuardInterface, models.WireGuardInterface, models.WireGuardPeer, models.WireGuardPeer]:
    """在写入事务内读取双端，避免停止和编辑各自根据过期状态下发任务。"""

    if writing:
        ensure_sqlite_transaction(db, immediate=True)
    interface = db.scalar(
        select(models.WireGuardInterface)
        .execution_options(populate_existing=writing)
        .options(selectinload(models.WireGuardInterface.peers))
        .where(models.WireGuardInterface.id == interface_id)
    )
    if interface is None:
        raise HTTPException(status_code=404, detail="interface not found")
    local_peer = next(
        (peer for peer in interface.peers if peer.peer_interface_id and peer.source == "managed-node"),
        None,
    )
    if local_peer is None:
        raise HTTPException(status_code=400, detail="wireguard config is not a managed node link")

    peer_interface = db.scalar(
        select(models.WireGuardInterface)
        .execution_options(populate_existing=writing)
        .options(selectinload(models.WireGuardInterface.peers))
        .where(models.WireGuardInterface.id == local_peer.peer_interface_id)
    )
    if peer_interface is None:
        raise HTTPException(status_code=404, detail="peer interface not found")
    peer_peer = next(
        (peer for peer in peer_interface.peers if peer.peer_interface_id == interface.id and peer.source == "managed-node"),
        None,
    )
    if peer_peer is None:
        raise HTTPException(status_code=400, detail="managed node link is incomplete")
    return interface, peer_interface, local_peer, peer_peer
