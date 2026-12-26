"""双端配置编排、入口匹配和密钥生成。"""

from __future__ import annotations

from base64 import b64encode
from ipaddress import IPv4Address, IPv6Address, ip_address
from secrets import token_bytes

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from fastapi import HTTPException
from sqlalchemy.orm import Session

from . import models
from .middleware_deployment import enqueue_middleware_tasks
from .wireguard_plans import require_single_peer_import
from .wireguard_tasks import enqueue_apply_config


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
