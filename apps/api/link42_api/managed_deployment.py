"""双端配置编排、入口匹配和密钥生成。"""

from __future__ import annotations

from base64 import b64encode
from ipaddress import IPv4Address, IPv6Address, ip_address
from itertools import chain
from secrets import token_bytes
from typing import TypeVar

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import models, schemas
from .import_candidates import require_current_import
from .middleware_deployment import enqueue_middleware_tasks
from .wireguard_middleware import effective_listen_port, has_custom_endpoint
from .wireguard_plans import require_single_peer_import
from .wireguard_tasks import enqueue_apply_config

_ManagedLink = TypeVar("_ManagedLink", schemas.ManagedLinkCreate, schemas.ManagedLinkUpdate)


def enqueue_managed_deployment(
    db: Session,
    middleware: dict | None,
    local_interface: models.WireGuardInterface,
    peer_interface: models.WireGuardInterface,
    local_endpoint: str | None,
    peer_endpoint: str | None,
    local_port: int | None,
    peer_port: int | None,
    cleanup_by_node: dict[int, int],
    *,
    only_nodes: set[int] | None = None,
) -> None:
    """创建、编辑和恢复中断的配置共用一条按节点排序的部署流程。"""

    prerequisites = enqueue_middleware_tasks(
        db, middleware, local_interface, peer_interface, local_endpoint, peer_endpoint,
        local_port, peer_port, after=cleanup_by_node, only_nodes=only_nodes,
    )
    for interface in (local_interface, peer_interface):
        if only_nodes is not None and interface.node_id not in only_nodes:
            continue
        if enqueue_apply_config(db, interface, after=prerequisites.get(interface.node_id)):
            interface.runtime_status = "starting"


def get_replace_interface(
    db: Session,
    interface_id: int | None,
    node_id: int,
) -> models.WireGuardInterface | None:
    """读取准备被受管连接替换的旧接口。"""

    if interface_id is None:
        return None
    interface = db.get(models.WireGuardInterface, interface_id, with_for_update=True, populate_existing=True)
    if interface is None or interface.node_id != node_id:
        raise HTTPException(status_code=404, detail="replace interface not found")
    if interface.source != "imported" or interface.managed:
        raise HTTPException(status_code=400, detail="replace interface must be unmanaged imported config")
    require_single_peer_import(interface)
    require_current_import(db, interface)
    return interface


def _endpoint_identity(host: str) -> IPv4Address | IPv6Address | str:
    """只比较地址本身，不经 DNS。IPv6 的接口作用域区分大小写。"""

    value = host.strip()
    if value.startswith("[") and value.endswith("]") and ":" in value:
        value = value[1:-1]
    try:
        return ip_address(value)
    except ValueError:
        return value.removesuffix(".").casefold()


def endpoint_points_to_node(endpoint_host: str | None, node: models.Node) -> bool:
    """判断旧导入配置中的 Endpoint 是否指向目标节点地址。"""

    if not endpoint_host:
        return False
    target = _endpoint_identity(endpoint_host)
    return bool(target) and any(target == _endpoint_identity(host) for host in node_endpoint_hosts(node))


def node_endpoint_hosts(node: models.Node) -> list[str]:
    """返回节点可被对端访问的地址列表，兼容旧数据中的单地址字段。"""

    values = [
        *(node.endpoint_ips or []),
        node.public_ip,
        node.management_ip,
        node.hostname,
    ]
    hosts: list[str] = []
    for value in values:
        if isinstance(value, str) and value and value not in hosts:
            hosts.append(value)
    return hosts


def require_node_endpoint(node: models.Node, host: str, detail: str) -> str:
    """校验并返回用户填写的入口地址。

    节点保存的入口地址用于下拉选项，但实机部署时常会临时填写内网地址、
    NAT 地址或域名，因此这里不强制要求 host 已登记到节点。
    """

    cleaned = host.strip()
    if not cleaned:
        raise HTTPException(status_code=400, detail=detail)
    return cleaned


def optional_node_endpoint(node: models.Node, host: str | None, detail: str) -> str | None:
    """校验并返回可选入口地址，留空表示该节点不提供可被对端拨入的 Endpoint。"""

    if host is None:
        return None
    cleaned = host.strip()
    if not cleaned:
        return None
    return require_node_endpoint(node, cleaned, detail)


def require_managed_link_endpoints(
    local_node: models.Node,
    peer_node: models.Node,
    local_endpoint_host: str | None,
    peer_endpoint_host: str | None,
    middleware: dict | None = None,
) -> tuple[str | None, str | None]:
    """校验受管连接入口地址；至少一端可拨入，另一端可因 NAT 或不对称出入口留空。"""

    local_endpoint = optional_node_endpoint(
        local_node,
        local_endpoint_host,
        "local endpoint address is not registered on node",
    )
    peer_endpoint = optional_node_endpoint(
        peer_node,
        peer_endpoint_host,
        "peer endpoint address is not registered on node",
    )
    proxy_host = middleware and middleware.get("type") == "udp2raw" and middleware.get("server_connect_host")
    if not local_endpoint and not peer_endpoint and not proxy_host:
        raise HTTPException(status_code=400, detail="at least one endpoint address is required")
    return local_endpoint, peer_endpoint


def _known_udp_ports(
    db: Session, nodes: set[int], replaced: set[int],
) -> dict[int, set[int]]:
    """合并台账、接口及其本机中间层。只读端口和扩展列，不加载密钥、Peer 或配置快照。"""

    used: dict[int, set[int]] = {node_id: set() for node_id in nodes}
    entry = models.PortInventoryEntry
    for node_id, port in db.execute(
        select(entry.node_id, entry.port).where(entry.node_id.in_(nodes), entry.protocol == "UDP")
    ):
        used[node_id].add(port)
    wg = models.WireGuardInterface
    for node_id, listen_port, extras in db.execute(
        select(wg.node_id, wg.listen_port, wg.extras).where(wg.node_id.in_(nodes), wg.id.not_in(replaced))
    ):
        settings = extras if isinstance(extras, dict) else {}
        ports = [effective_listen_port(listen_port, settings.get("custom_config"))]
        endpoint = settings.get("managed_endpoint")
        if isinstance(endpoint, dict) and endpoint.get("host"):
            ports.append(endpoint.get("port"))
        middleware = settings.get("middleware")
        if isinstance(middleware, dict) and middleware.get("type") == "udp2raw" and middleware.get("enabled"):
            # 旧版双方共用同一份中间层参数，无法从单侧可靠判断方向时保留两个端口。
            side = middleware.get("server_side") if isinstance(endpoint, dict) else None
            if side != "local":
                ports.append(middleware.get("client_listen_port"))
            if side != "peer" and middleware.get("raw_mode") == "udp":
                ports.append(middleware.get("server_listen_port"))
        used[node_id].update(port for port in ports if isinstance(port, int))
    return used


def _available_port(
    used: set[int], limits: models.PortInventorySetting | None, previous: models.WireGuardInterface | None,
) -> int:
    """编辑、接管时优先沿用本接口的端口，新增按台账范围从常用端口起循环查找。"""

    if previous:
        current = effective_listen_port(previous.listen_port, previous.interface_custom_config)
        if current and current not in used:
            return current
    low = limits.range_start if limits and limits.range_start else 1024
    high = limits.range_end if limits and limits.range_end else 65535
    start = 51820 if low <= 51820 <= high else low
    for port in chain(range(start, high + 1), range(low, start)):
        if port not in used:
            return port
    raise HTTPException(status_code=409, detail="no available WireGuard listen port")


def resolve_direct_ports(
    db: Session,
    payload: _ManagedLink,
    local_node_id: int,
    peer_node_id: int,
    previous_local: models.WireGuardInterface | None = None,
    previous_peer: models.WireGuardInterface | None = None,
) -> _ManagedLink:
    """在两节点写锁内补全直连端口。已有任一侧可拨入时，允许另一侧使用动态源端口。"""

    if (payload.udp2raw and payload.udp2raw.enabled) or (payload.mimic and payload.mimic.enabled):
        return payload
    if (
        (payload.local_endpoint_host and (payload.local_endpoint_port or effective_listen_port(
            payload.local_listen_port, payload.local_interface_custom_config,
        )))
        or (payload.peer_endpoint_host and (payload.peer_endpoint_port or effective_listen_port(
            payload.peer_listen_port, payload.peer_interface_custom_config,
        )))
        or has_custom_endpoint(payload.local_peer_custom_config)
        or has_custom_endpoint(payload.peer_peer_custom_config)
    ):
        return payload

    destinations = [
        ("local_listen_port", local_node_id, previous_local, payload.local_endpoint_host),
        ("peer_listen_port", peer_node_id, previous_peer, payload.peer_endpoint_host),
    ]
    nodes = {node_id for _, node_id, _, host in destinations if host}
    replaced = {interface.id for interface in (previous_local, previous_peer) if interface}
    used = _known_udp_ports(db, nodes, replaced)
    setting = models.PortInventorySetting
    limits = {item.node_id: item for item in db.scalars(select(setting).where(setting.node_id.in_(nodes)))}
    return payload.model_copy(update={
        field: _available_port(used[node_id], limits.get(node_id), previous)
        for field, node_id, previous, host in destinations if host
    })


def generate_wireguard_keypair() -> tuple[str, str]:
    """生成与 wg genkey / pubkey 格式一致的 32 字节密钥对。"""

    # wg genkey 在序列化前按 RFC 7748 第 5 节规范化私钥。公钥由密码库生成。
    raw = bytearray(token_bytes(32))
    raw[0] &= 248
    raw[31] = (raw[31] & 127) | 64
    private = X25519PrivateKey.from_private_bytes(bytes(raw))
    public = private.public_key().public_bytes_raw()
    return b64encode(raw).decode("ascii"), b64encode(public).decode("ascii")


def generate_preshared_key() -> str:
    """预共享密钥使用独立随机材料，保留全部 256 位。"""

    return b64encode(token_bytes(32)).decode("ascii")
