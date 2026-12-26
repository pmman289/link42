"""Web 请求鉴权、可信代理与响应安全头。"""

from __future__ import annotations

import ipaddress
import re
from functools import lru_cache

from starlette._utils import get_route_path
from fastapi import HTTPException, Request, Response
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from . import database
from .api_errors import LOOKING_GLASS_API_PREFIX
from .config import settings
from .web_sessions import (
    WEB_CSRF_HEADER,
    request_uses_cookie_session,
    require_web_session,
)

_Network = ipaddress.IPv4Network | ipaddress.IPv6Network
_MAX_PROXY_HOPS = 32


def is_api_auth_exempt(path: str) -> bool:
    """API 鉴权白名单：健康检查、登录和 Agent 自身 token 接口。"""

    if path in {
        "/api/health",
        "/api/ready",
        "/api/auth/login",
        "/api/branding",
        "/api/agent/register",
        "/api/agent/heartbeat",
        "/api/agent/tasks/poll",
        "/api/agent/link-monitors/poll",
        "/api/agent/link-monitors/result",
    }:
        return True
    return (
        re.fullmatch(r"/api/agent/tasks/\d+/result", path) is not None
        or re.fullmatch(r"/api/agent/releases/[^/]+/(?:download|sha256)", path) is not None
        or re.fullmatch(r"/api/agent/plugins/udp2raw/assets/[^/]+", path) is not None
    )


def normalized_header_ip(value: str) -> str | None:
    """解析单个 IPv4、IPv6 或带端口的地址。拒绝模糊的后缀、作用域和引号。"""

    candidate = value.strip(" \t")
    if candidate.startswith('"') and candidate.endswith('"'):
        candidate = candidate[1:-1]
    if not candidate or "%" in candidate or len(candidate) > 64:
        return None
    port = None
    bracketed = candidate.startswith("[")
    if bracketed:
        match = re.fullmatch(r"\[([^\]]+)\](?::([0-9]{1,5}))?", candidate)
        if match is None:
            return None
        candidate, port = match.groups()
    elif candidate.count(":") == 1 and "." in candidate:
        candidate, port = candidate.split(":")
    if port is not None and (not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535):
        return None
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        return None
    if bracketed and address.version != 6:
        return None
    return str(address)


@lru_cache(maxsize=8)
def _trusted_networks(configured: str) -> tuple[_Network, ...]:
    """配置加载时已验证 CIDR。缓存按配置值区分，空配置不信任任何转发头。"""

    try:
        return tuple(ipaddress.ip_network(value.strip(), strict=False) for value in configured.split(",") if value.strip())
    except ValueError:
        return ()


def _trusted(value: str | None) -> bool:
    if not value:
        return False
    address = ipaddress.ip_address(value)
    return any(address in network for network in _trusted_networks(settings.trusted_proxy_cidrs))


def request_direct_peer_is_trusted(request: Request) -> bool:
    """仅检查 TCP 直连来源，不参考任何转发头。"""

    return bool(request.client and _trusted(normalized_header_ip(request.client.host)))


def _forwarded_for(section: str) -> str | None:
    """解析 Forwarded 的一个代理段，拒绝重复 for、未知来源和残缺字段。"""

    values = []
    for pair in section.split(";"):
        key, separator, value = pair.strip().partition("=")
        if not separator or not key or not value:
            return None
        if key.lower() == "for":
            values.append(value)
    return normalized_header_ip(values[0]) if len(values) == 1 else None


def _source_and_hops(request: Request) -> tuple[str | None, int]:
    """只有当前一跳受信时才继续向左取值。首个非可信来源之前的内容由它自行提供。"""

    if request.client is None:
        return None, 0
    peer = normalized_header_ip(request.client.host)
    if peer is None or not _trusted(peer):
        return peer or request.client.host, 0
    for header, parse in (("x-forwarded-for", normalized_header_ip), ("forwarded", _forwarded_for)):
        lines = request.headers.getlist(header)
        if not lines:
            continue
        last, hops = peer, 0
        for line in reversed(lines):
            for value in reversed(line.rsplit(",", _MAX_PROXY_HOPS)):
                if hops >= _MAX_PROXY_HOPS:
                    return peer, 0
                address = parse(value)
                if not address:
                    # 不跳过损坏的链路，也不回退到优先级更低且可能由客户端提供的头。
                    return peer, 0
                hops += 1
                last = address
                if not _trusted(address):
                    return address, hops
        return last, hops
    for header in ("x-real-ip", "cf-connecting-ip"):
        values = request.headers.getlist(header)
        if values:
            address = normalized_header_ip(values[0]) if len(values) == 1 else None
            return (address, 1) if address else (peer, 0)
    return peer, 0


def request_source_ip(request: Request) -> str | None:
    """登录限流和访问审计使用同一个可信来源。"""

    return _source_and_hops(request)[0]


def request_is_secure(request: Request) -> bool:
    """HTTPS 直连或受信代理标明的外部 HTTPS 请求。多值协议按可信跳数对齐。"""

    if request.url.scheme == "https":
        return True
    protocols = request.headers.getlist("x-forwarded-proto")
    if not protocols or not request_direct_peer_is_trusted(request):
        return False
    values = ",".join(protocols).rsplit(",", _MAX_PROXY_HOPS)
    if len(values) == 1:
        return values[0].strip().lower() == "https"
    _, hops = _source_and_hops(request)
    return 0 < hops <= len(values) and values[-hops].strip().lower() == "https"


def authenticate_web_request(request: Request) -> None:
    """在同一工作线程内创建、使用并释放同步数据库会话。"""

    with database.SessionLocal() as db:
        require_web_session(request, db)


async def require_api_authentication(request: Request, call_next):
    """为所有非白名单 API 统一加 Web 鉴权，避免遗漏单个路由。"""

    if request.method == "OPTIONS":
        return add_security_headers(request, await call_next(request))
    path = get_route_path(request.scope)
    if path.startswith("/api/") and not is_api_auth_exempt(path):
        if (
            request.method not in {"GET", "HEAD", "OPTIONS"}
            and request_uses_cookie_session(request)
            and request.headers.get(WEB_CSRF_HEADER) != "1"
        ):
            response = JSONResponse(status_code=403, content={"detail": "CSRF validation failed"})
            return add_security_headers(request, response)
        try:
            await run_in_threadpool(authenticate_web_request, request)
        except HTTPException as exc:
            response = JSONResponse(status_code=exc.status_code, content={"detail": exc.detail}, headers=exc.headers)
            return add_security_headers(request, response)
    return add_security_headers(request, await call_next(request))


def add_security_headers(request: Request, response: Response) -> Response:
    """为浏览器响应增加 CSP 和常用纵深防御响应头。"""

    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; "
        "script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob: http: https:; "
        "font-src 'self' data:; connect-src 'self'",
    )
    if request_is_secure(request):
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
    path = get_route_path(request.scope)
    if path == "/api" or path.startswith(("/api/", LOOKING_GLASS_API_PREFIX)):
        response.headers["Cache-Control"] = "no-store"
    return response
