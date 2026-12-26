"""受管 WireGuard 中间层的方向、入口、参数校验和 Agent 任务参数。"""

from __future__ import annotations

import ipaddress

from fastapi import HTTPException
from link42_common.security import generate_token
from link42_wireguard import parse_wg_quick
from sqlalchemy.orm import Session

from . import models, schemas
from .task_queue import find_config_task
from .wireguard_service import split_endpoint


def normalize_udp2raw_config(payload: schemas.Udp2RawMiddlewareConfig | None) -> dict | None:
    """清洗 udp2raw 插件配置，未启用时返回 None。"""

    if payload is None or not payload.enabled:
        return None
    if payload.server_listen_port is None:
        raise HTTPException(status_code=400, detail="udp2raw server listen port is required")
    if payload.client_listen_port is None:
        raise HTTPException(status_code=400, detail="udp2raw client listen port is required")
    server_listen_host = require_udp2raw_ip(
        payload.server_listen_host.strip() or "0.0.0.0",
        "udp2raw server listen host",
    )
    server_connect_host = (
        require_udp2raw_ip(payload.server_connect_host.strip(), "udp2raw server connect host")
        if payload.server_connect_host
        else None
    )
    server_forward_host = (
        require_udp2raw_ip(payload.server_forward_host.strip(), "udp2raw server forward host")
        if payload.server_forward_host
        else None
    )
    client_listen_host = require_udp2raw_ip(
        payload.client_listen_host.strip() or "127.0.0.1",
        "udp2raw client listen host",
    )
    return {
        "type": "udp2raw",
        "enabled": True,
        "server_side": payload.server_side,
        "server_listen_host": server_listen_host,
        "server_connect_host": server_connect_host,
        "server_listen_port": payload.server_listen_port,
        "server_forward_host": server_forward_host,
        "server_forward_port": payload.server_forward_port,
        "client_listen_host": client_listen_host,
        "client_listen_port": payload.client_listen_port,
        "raw_mode": payload.raw_mode,
        "cipher_mode": payload.cipher_mode,
        "auth_mode": payload.auth_mode,
        "password": payload.password or generate_token("u2r"),
        "auto_rule": payload.auto_rule,
    }


def require_udp2raw_ip(value: str, field_name: str) -> str:
    """udp2raw 的 -r 目标必须是 IP 字面量，不能是域名。"""

    try:
        ipaddress.ip_address(value)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"{field_name} must be an IP address for udp2raw") from exc
    return value


def require_mimic_ip(value: str, field_name: str) -> str:
    """mimic filter 使用 IP 字面量，IPv6 由 Agent 渲染为方括号格式。"""

    try:
        ipaddress.ip_address(value)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"{field_name} must be an IP address for mimic") from exc
    return value


def managed_link_middleware(interface: models.WireGuardInterface) -> dict | None:
    """读取受管连接绑定的中间层配置。"""

    extras = interface.extras if isinstance(interface.extras, dict) else {}
    middleware = extras.get("middleware")
    return middleware if isinstance(middleware, dict) and middleware.get("enabled") else None


def normalize_mimic_config(payload: schemas.MimicMiddlewareConfig | None) -> dict | None:
    """清洗 mimic 插件配置，未启用时返回 None。"""

    if payload is None or not payload.enabled:
        return None
    if not payload.local_bind_interface:
        raise HTTPException(status_code=400, detail="mimic local bind interface is required")
    if not payload.peer_bind_interface:
        raise HTTPException(status_code=400, detail="mimic peer bind interface is required")
    return {
        "type": "mimic",
        "enabled": True,
        "local_bind_interface": payload.local_bind_interface.strip(),
        "peer_bind_interface": payload.peer_bind_interface.strip(),
        "xdp_mode": payload.xdp_mode,
        "link_type": payload.link_type,
        "handshake_interval": payload.handshake_interval,
        "keepalive_interval": payload.keepalive_interval,
        "padding": payload.padding,
    }


def normalize_middleware_config(
    udp2raw_payload: schemas.Udp2RawMiddlewareConfig | None,
    mimic_payload: schemas.MimicMiddlewareConfig | None,
    previous: dict | None = None,
) -> dict | None:
    """统一清洗连接中间层配置；一次只能启用一种中间层。"""

    if (
        udp2raw_payload and udp2raw_payload.enabled and not udp2raw_payload.password
        and previous and previous.get("type") == "udp2raw" and previous.get("password")
    ):
        udp2raw_payload = udp2raw_payload.model_copy(update={"password": previous["password"]})
    udp2raw = normalize_udp2raw_config(udp2raw_payload)
    mimic = normalize_mimic_config(mimic_payload)
    if udp2raw and mimic:
        raise HTTPException(status_code=400, detail="only one middleware can be enabled")
    return udp2raw or mimic


def validate_udp2raw_port_conflicts(
    middleware: dict | None,
    local_listen_port: int | None,
    peer_listen_port: int | None,
) -> None:
    """校验 udp2raw 与同机 WireGuard 不会占用冲突的 UDP 端口。"""

    if not middleware or middleware.get("type") != "udp2raw":
        return
    server_side = str(middleware.get("server_side") or "peer")
    server_wireguard_port = local_listen_port if server_side == "local" else peer_listen_port
    client_wireguard_port = peer_listen_port if server_side == "local" else local_listen_port
    if server_wireguard_port is None:
        raise HTTPException(status_code=400, detail="udp2raw server side requires WireGuard listen port")
    if client_wireguard_port == middleware.get("client_listen_port"):
        raise HTTPException(
            status_code=400,
            detail="udp2raw client listen port conflicts with WireGuard listen port on the same node",
        )
    if middleware.get("raw_mode") == "udp" and server_wireguard_port == middleware.get("server_listen_port"):
        raise HTTPException(
            status_code=400,
            detail="udp2raw UDP server port conflicts with WireGuard listen port on the same node",
        )


def effective_listen_port(listen_port: int | None, custom_config: str | None) -> int | None:
    """遵循渲染顺序，结构化的监听端口优先，兼容只在高级选项中写 ListenPort 的配置。"""

    if listen_port:
        return listen_port
    if isinstance(custom_config, str) and custom_config:
        port = parse_wg_quick(f"[Interface]\n{custom_config}").listen_port
        if port and 1 <= port <= 65535:
            return port
    return None


def has_custom_endpoint(custom_config: str | None) -> bool:
    """自动选端口不能遮盖用户已在 Peer 高级选项中写明的 Endpoint。"""

    if not custom_config:
        return False
    peer = parse_wg_quick(f"[Peer]\n{custom_config}").peers[0]
    host, port = split_endpoint(peer.endpoint)
    return bool(host and port and 1 <= port <= 65535)


def apply_middleware_to_peers(
    middleware: dict | None,
    local_interface: models.WireGuardInterface,
    peer_interface: models.WireGuardInterface,
    local_peer: models.WireGuardPeer,
    peer_peer: models.WireGuardPeer,
    local_endpoint: str | None,
    peer_endpoint: str | None,
    local_endpoint_port: int | None = None,
    peer_endpoint_port: int | None = None,
) -> None:
    """根据中间层类型更新 WireGuard Peer Endpoint。"""

    if middleware and middleware.get("type") == "udp2raw":
        apply_udp2raw_to_peers(
            middleware,
            local_interface,
            peer_interface,
            local_peer,
            peer_peer,
            local_endpoint,
            peer_endpoint,
            local_endpoint_port,
            peer_endpoint_port,
        )
        return
    for peer, interface, host, mapped in (
        (local_peer, peer_interface, peer_endpoint, peer_endpoint_port),
        (peer_peer, local_interface, local_endpoint, local_endpoint_port),
    ):
        # 未配端口的主动端仍在 managed_endpoint 中保存原始入口，但 Peer 只记录真正会渲染的地址。
        port = mapped or effective_listen_port(interface.listen_port, interface.interface_custom_config)
        peer.endpoint_port = port if host else None
        peer.endpoint_host = host if peer.endpoint_port else None


def apply_udp2raw_to_peers(
    middleware: dict | None,
    local_interface: models.WireGuardInterface,
    peer_interface: models.WireGuardInterface,
    local_peer: models.WireGuardPeer,
    peer_peer: models.WireGuardPeer,
    local_endpoint: str | None,
    peer_endpoint: str | None,
    local_endpoint_port: int | None = None,
    peer_endpoint_port: int | None = None,
) -> None:
    """根据单向 udp2raw 配置覆盖 WireGuard Peer Endpoint。"""

    if not middleware:
        apply_middleware_to_peers(
            None, local_interface, peer_interface, local_peer, peer_peer,
            local_endpoint, peer_endpoint, local_endpoint_port, peer_endpoint_port,
        )
        return

    server_side = middleware["server_side"]
    if server_side == "peer":
        if peer_interface.listen_port is None:
            raise HTTPException(status_code=400, detail="udp2raw server side requires WireGuard listen port")
        local_peer.endpoint_host = middleware["client_listen_host"]
        local_peer.endpoint_port = middleware["client_listen_port"]
        peer_peer.endpoint_host = None
        peer_peer.endpoint_port = None
    else:
        if local_interface.listen_port is None:
            raise HTTPException(status_code=400, detail="udp2raw server side requires WireGuard listen port")
        local_peer.endpoint_host = None
        local_peer.endpoint_port = None
        peer_peer.endpoint_host = middleware["client_listen_host"]
        peer_peer.endpoint_port = middleware["client_listen_port"]


def udp2raw_instance_name(local_interface: models.WireGuardInterface, peer_interface: models.WireGuardInterface) -> str:
    """新连接持久化独立实例名，历史连接继续使用原服务名。"""

    extras = local_interface.extras if isinstance(local_interface.extras, dict) else {}
    if extras.get("middleware_instance"):
        return extras["middleware_instance"]
    return f"link42-{min(local_interface.id, peer_interface.id)}-{max(local_interface.id, peer_interface.id)}"


def udp2raw_endpoint_payloads(
    middleware: dict | None,
    local_interface: models.WireGuardInterface,
    peer_interface: models.WireGuardInterface,
    local_endpoint: str | None,
    peer_endpoint: str | None,
) -> list[tuple[models.WireGuardInterface, str, dict]]:
    """生成双方 udp2raw Agent payload；返回 interface、task_type、payload。"""

    if not middleware:
        return []
    instance = udp2raw_instance_name(local_interface, peer_interface)
    server_side = middleware["server_side"]
    if server_side == "peer":
        server_interface = peer_interface
        client_interface = local_interface
        server_public_host = peer_endpoint
    else:
        server_interface = local_interface
        client_interface = peer_interface
        server_public_host = local_endpoint
    if server_interface.listen_port is None:
        raise HTTPException(status_code=400, detail="udp2raw server side requires WireGuard listen port")
    endpoint_host = middleware.get("server_connect_host") or server_public_host
    if not isinstance(endpoint_host, str) or not endpoint_host:
        raise HTTPException(status_code=400, detail="udp2raw server endpoint address is required")
    server_connect_host = require_udp2raw_ip(
        endpoint_host,
        "udp2raw server connect host",
    )
    outer_ip_version = ipaddress.ip_address(server_connect_host).version
    server_listen_host = require_udp2raw_ip(
        middleware.get("server_listen_host") or ("::" if outer_ip_version == 6 else "0.0.0.0"),
        "udp2raw server listen host",
    )
    listen_ip = ipaddress.ip_address(server_listen_host)
    if listen_ip.is_unspecified:
        server_listen_host = server_connect_host if middleware.get("raw_mode") == "icmp" else (
            "::" if outer_ip_version == 6 else "0.0.0.0"
        )
    elif listen_ip.version != outer_ip_version:
        raise HTTPException(status_code=400, detail="udp2raw server listen address must match outer IP version")
    server_forward_host = require_udp2raw_ip(
        middleware.get("server_forward_host") or "127.0.0.1",
        "udp2raw server forward host",
    )
    server_forward_port = middleware.get("server_forward_port") or server_interface.listen_port

    common = {
        "plugin": "udp2raw",
        "instance": instance,
        "raw_mode": middleware["raw_mode"],
        "cipher_mode": middleware["cipher_mode"],
        "auth_mode": middleware.get("auth_mode") or "md5",
        "password": middleware["password"],
        "auto_rule": middleware["auto_rule"],
    }
    server_payload = {
        **common,
        "mode": "server",
        "listen_host": server_listen_host,
        "listen_port": middleware["server_listen_port"],
        "remote_host": server_forward_host,
        "remote_port": server_forward_port,
    }
    client_payload = {
        **common,
        "mode": "client",
        "listen_host": middleware["client_listen_host"],
        "listen_port": middleware["client_listen_port"],
        "remote_host": server_connect_host,
        "remote_port": middleware["server_listen_port"],
    }
    return [
        (server_interface, "middleware.udp2raw.apply", server_payload),
        (client_interface, "middleware.udp2raw.apply", client_payload),
    ]


def middleware_instance_name(local_interface: models.WireGuardInterface, peer_interface: models.WireGuardInterface) -> str:
    """生成中间层实例名，当前复用 udp2raw 的双端稳定命名规则。"""

    return udp2raw_instance_name(local_interface, peer_interface)


def mimic_endpoint_payloads(
    middleware: dict | None,
    local_interface: models.WireGuardInterface,
    peer_interface: models.WireGuardInterface,
    local_endpoint: str | None,
    peer_endpoint: str | None,
    local_endpoint_port: int | None = None,
    peer_endpoint_port: int | None = None,
) -> list[tuple[models.WireGuardInterface, str, dict]]:
    """生成双方 mimic Agent payload；mimic 透明处理真实 WireGuard Endpoint。"""

    if not middleware or middleware.get("type") != "mimic":
        return []
    if not local_endpoint or not peer_endpoint:
        raise HTTPException(status_code=400, detail="mimic requires endpoint address on both sides")
    if local_interface.listen_port is None or peer_interface.listen_port is None:
        raise HTTPException(status_code=400, detail="mimic requires WireGuard listen port on both sides")
    instance = middleware_instance_name(local_interface, peer_interface)
    common = {
        "plugin": "mimic",
        "instance": instance,
        "xdp_mode": middleware["xdp_mode"],
        "link_type": middleware["link_type"],
        "handshake_interval": middleware.get("handshake_interval"),
        "keepalive_interval": middleware.get("keepalive_interval"),
        "padding": middleware.get("padding"),
    }
    peer_endpoint = require_mimic_ip(peer_endpoint, "mimic peer endpoint")
    local_endpoint = require_mimic_ip(local_endpoint, "mimic local endpoint")
    local_peer_port = peer_endpoint_port or peer_interface.listen_port
    peer_peer_port = local_endpoint_port or local_interface.listen_port
    return [
        (
            local_interface,
            "middleware.mimic.apply",
            {
                **common,
                "bind_interface": middleware["local_bind_interface"],
                "local_host": local_endpoint,
                "local_port": local_interface.listen_port,
                "peer_host": peer_endpoint,
                "peer_port": local_peer_port,
                "filter_origin": "remote",
            },
        ),
        (
            peer_interface,
            "middleware.mimic.apply",
            {
                **common,
                "bind_interface": middleware["peer_bind_interface"],
                "local_host": peer_endpoint,
                "local_port": peer_interface.listen_port,
                "peer_host": local_endpoint,
                "peer_port": peer_peer_port,
                "filter_origin": "remote",
            },
        ),
    ]


def middleware_task_payloads(
    middleware: dict | None,
    local_interface: models.WireGuardInterface,
    peer_interface: models.WireGuardInterface,
    action: str,
) -> list[tuple[models.WireGuardInterface, str, dict]]:
    """按旧中间层配置生成 stop/delete 等清理任务 payload。"""

    if not middleware:
        return []
    instance = middleware_instance_name(local_interface, peer_interface)
    if middleware.get("type") == "udp2raw":
        server_side = middleware.get("server_side") or "peer"
        local_mode = "server" if server_side == "local" else "client"
        peer_mode = "client" if server_side == "local" else "server"
        return [
            (
                local_interface,
                f"middleware.udp2raw.{action}",
                {"plugin": "udp2raw", "instance": instance, "mode": local_mode},
            ),
            (
                peer_interface,
                f"middleware.udp2raw.{action}",
                {"plugin": "udp2raw", "instance": instance, "mode": peer_mode},
            ),
        ]
    if middleware.get("type") == "mimic":
        return [
            (
                local_interface,
                f"middleware.mimic.{action}",
                {"plugin": "mimic", "instance": instance, "bind_interface": middleware["local_bind_interface"]},
            ),
            (
                peer_interface,
                f"middleware.mimic.{action}",
                {"plugin": "mimic", "instance": instance, "bind_interface": middleware["peer_bind_interface"]},
            ),
        ]
    raise HTTPException(status_code=400, detail="unsupported middleware type")


def reverse_middleware(middleware: dict | None) -> dict | None:
    """连接翻转时保持实际服务器、客户端和绑定网卡不变。"""

    if not middleware:
        return None
    result = middleware.copy()
    if result.get("type") == "udp2raw":
        result["server_side"] = "peer" if middleware.get("server_side") == "local" else "local"
    elif result.get("type") == "mimic":
        result["local_bind_interface"] = middleware.get("peer_bind_interface")
        result["peer_bind_interface"] = middleware.get("local_bind_interface")
    return result


def store_link_settings(
    interface: models.WireGuardInterface, middleware: dict | None, host: str | None, port: int | None,
) -> None:
    """分别保存实际入口和隧道 Endpoint，切换或关闭代理时仍能取回原始地址。"""

    extras = dict(interface.extras) if isinstance(interface.extras, dict) else {}
    extras["managed_endpoint"] = {"host": host, "port": port}
    if middleware:
        extras["middleware"] = middleware
    else:
        extras.pop("middleware", None)
    interface.extras = extras


def oriented_middleware(
    db: Session, local: models.WireGuardInterface, peer: models.WireGuardInterface,
) -> dict | None:
    """从当前节点视角读取中间层，兼容两端保存同一份配置的历史记录。"""

    middleware = managed_link_middleware(local)
    if not middleware or isinstance((local.extras or {}).get("managed_endpoint"), dict):
        return middleware
    if middleware != managed_link_middleware(peer):
        return middleware
    if middleware.get("type") == "udp2raw" and local.peers:
        # 历史客户端指向本机转发端口，服务端不设置 Peer Endpoint。
        client = local.peers[0].endpoint_host is not None
        return {**middleware, "server_side": "peer" if client else "local"}
    if middleware.get("type") == "mimic" and middleware.get("local_bind_interface") != middleware.get("peer_bind_interface"):
        task = find_config_task(
            db, local, ["middleware.mimic.apply"], ["pending", "running", "succeeded", "failed"],
        )
        if task is not None and task.payload.get("instance") == middleware_instance_name(local, peer):
            bind = task.payload.get("bind_interface")
            if bind in (middleware.get("local_bind_interface"), middleware.get("peer_bind_interface")):
                return middleware if bind == middleware["local_bind_interface"] else reverse_middleware(middleware)
        # 更早的库可能已清理任务。创建连接时先插入本端再插入对端。
        if local.id > peer.id:
            return reverse_middleware(middleware)
    return middleware


def managed_endpoint(
    interface: models.WireGuardInterface, incoming: models.WireGuardPeer, middleware: dict | None, side: str,
) -> tuple[str | None, int | None]:
    extras = interface.extras if isinstance(interface.extras, dict) else {}
    original = extras.get("managed_endpoint")
    if isinstance(original, dict):
        return original.get("host"), original.get("port")
    if middleware and middleware.get("type") == "udp2raw":
        # 不能把旧记录中的本地代理地址作为真实入口再提交。
        host = middleware.get("server_connect_host") if middleware.get("server_side") == side else None
        return host, None
    return incoming.endpoint_host, incoming.endpoint_port


def managed_link_view(
    db: Session,
    local: models.WireGuardInterface,
    peer: models.WireGuardInterface,
    local_peer: models.WireGuardPeer,
    peer_peer: models.WireGuardPeer,
) -> dict[str, object]:
    """管理页面仅需知道口令是否存在，密钥正文只交给目标 Agent。"""

    middleware = oriented_middleware(db, local, peer)
    local_host, local_port = managed_endpoint(local, peer_peer, middleware, "local")
    peer_host, peer_port = managed_endpoint(peer, local_peer, middleware, "peer")
    if middleware:
        middleware = middleware.copy()
        if "password" in middleware:
            middleware["has_password"] = bool(middleware.pop("password"))
    return {
        "local_interface": local, "peer_interface": peer, "local_peer": local_peer, "peer_peer": peer_peer,
        "local_endpoint_host": local_host, "local_endpoint_port": local_port,
        "peer_endpoint_host": peer_host, "peer_endpoint_port": peer_port,
        "middleware": middleware,
    }
