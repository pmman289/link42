"""第三方查询和节点诊断共用的纯参数校验，不依赖主控和系统命令。"""

from __future__ import annotations

import ipaddress
import re

LOOKING_GLASS_TARGET_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}\.?$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.?$"
)
LOOKING_GLASS_BIRD_PROTOCOL_NAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.:-]{0,63}$")
MIN_BGP_ASN = 1
MAX_BGP_ASN = 4294967295


def valid_ipv6_zone(value: str) -> bool:
    """IPv6 区域标识限定为本地接口名称。"""

    return (
        not value.startswith("-")
        and value not in {".", ".."}
        and re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", value, flags=re.ASCII) is not None
    )


def normalize_route_address(value: object) -> str:
    """BIRD 路由查询仅接受单个地址，不能附带端口、作用域或其它查询参数。"""

    text = value.strip() if isinstance(value, str) else ""
    if "%" in text:
        raise ValueError("BIRD route lookup does not accept an IPv6 zone")
    try:
        return str(ipaddress.ip_address(text))
    except ValueError as exc:
        raise ValueError("ip must be a valid IPv4 or IPv6 address") from exc


def normalize_looking_glass_target(value: object) -> str:
    """规范化第三方诊断目标，允许 IP 或普通域名。"""

    cleaned = value.strip() if isinstance(value, str) else ""
    if not cleaned:
        raise ValueError("target is required")
    try:
        address = ipaddress.ip_address(cleaned)
    except ValueError:
        pass
    else:
        if isinstance(address, ipaddress.IPv6Address) and address.scope_id and not valid_ipv6_zone(address.scope_id):
            raise ValueError("invalid IPv6 zone")
        return str(address)
    if LOOKING_GLASS_TARGET_HOSTNAME_RE.fullmatch(cleaned) and ".." not in cleaned:
        return cleaned.rstrip(".").lower()
    raise ValueError("target must be a valid IP address or hostname")


def normalize_bird_protocol_name(value: object) -> str:
    """规范化 BIRD 协议名称，只允许 birdc 固定参数可安全接收的标识符。"""

    cleaned = value.strip() if isinstance(value, str) else ""
    if LOOKING_GLASS_BIRD_PROTOCOL_NAME_RE.fullmatch(cleaned):
        return cleaned
    raise ValueError("protocol_name must use 1-64 characters: letters, numbers, _, ., :, -")


def normalize_bgp_asn(value: object) -> int:
    """规范化第三方 BIRD ASN 查询参数，只允许 32 位 BGP ASN。"""

    text = str(value).strip()
    if not re.fullmatch(r"[0-9]{1,10}", text):
        raise ValueError("asn must be an integer between 1 and 4294967295")
    parsed = int(text)
    if MIN_BGP_ASN <= parsed <= MAX_BGP_ASN:
        return parsed
    raise ValueError("asn must be an integer between 1 and 4294967295")
