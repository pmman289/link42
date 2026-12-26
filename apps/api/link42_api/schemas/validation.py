"""API 公用字段的校验、时间约定与响应脱敏。"""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from typing import Annotated, Any, TypeVar
from urllib.parse import urlparse

from pydantic import BeforeValidator, Field
from pydantic.json_schema import SkipJsonSchema

# SQLite INTEGER 最大值为有符号 64 位。送入数据库前拒绝越界编号与布尔值。
MAX_DATABASE_ID = 2**63 - 1
PositiveId = Annotated[int, Field(strict=True, ge=1, le=MAX_DATABASE_ID)]


def parse_url_id(value: str) -> int:
    """路径或连接引用只接受十进制正编号，不做浮点数、符号或 Unicode 数字转换。"""

    if not isinstance(value, str) or len(value) > 19 or not value.isascii() or not value.isdecimal():
        raise ValueError("invalid resource identifier")
    parsed = int(value)
    if not 1 <= parsed <= MAX_DATABASE_ID:
        raise ValueError("resource identifier is outside database range")
    return parsed


PathId = Annotated[PositiveId, BeforeValidator(parse_url_id)]


def _require_non_null(value: object) -> object:
    if value is None:
        raise ValueError("field must not be null")
    return value


_Value = TypeVar("_Value")
# PATCH 省略时用 None 标记未提交。显式 null 由校验器拒绝，客户端契约也不声明可空。
PatchField = Annotated[
    _Value | SkipJsonSchema[None],
    BeforeValidator(_require_non_null),
    Field(default_factory=lambda: None),
]


def _read_string_list(value: Any) -> list[str]:
    """把旧库中的 JSON 列字段安全转换为字符串列表。"""

    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, str)]


def _read_object(value: Any) -> dict[str, Any]:
    """把旧库中的 JSON 对象字段安全转换为对象。"""

    return value if isinstance(value, dict) else {}


def serialize_utc_timestamp(value: datetime | None) -> int | None:
    """把数据库里的 UTC 时间序列化成 Unix 秒级时间戳。"""

    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    else:
        value = value.astimezone(timezone.utc)
    return int(value.timestamp())


def normalize_database_datetime(value: datetime | None) -> datetime | None:
    """把外部时间统一成数据库使用的 UTC naive datetime。"""

    if value is None:
        return None
    if value.tzinfo is None:
        return value
    return value.astimezone(timezone.utc).replace(tzinfo=None)


_SECRET_FIELDS = {"privatekey", "privatekeyvalue", "presharedkey", "presharedkeyvalue"}
# 旧的 diff 有时把末行和下一条变更直接拼接。扫描赋值本身，不依赖行首、缩进和 +/- 前缀。
_SECRET_ASSIGNMENT = re.compile(
    r"(?i)(?<!\w)((?:privatekey|presharedkey)[^\S\r\n]*=[^\S\r\n]*)[^\r\n\v\f\x1c-\x1e\x85\u2028\u2029]*"
)
_SECRET_JSON = re.compile(
    r'(?i)("(?:private|preshared)[_-]?key(?:[_-]?value)?"\s*:\s*")(?:\\.|[^"\\])*(")'
)


def redact_wireguard_response_secrets(value: Any) -> Any:
    """递归隐藏响应对象里的 WireGuard 私钥、预共享密钥和配置行。"""

    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for key, item in value.items():
            normalized = str(key).casefold().replace("-", "").replace("_", "")
            if normalized in _SECRET_FIELDS:
                result[str(key)] = "<REDACTED>" if item else item
            else:
                result[str(key)] = redact_wireguard_response_secrets(item)
        return result
    if isinstance(value, list):
        return [redact_wireguard_response_secrets(item) for item in value]
    if isinstance(value, str):
        value = _SECRET_JSON.sub(r"\1<REDACTED>\2", value)
        return _SECRET_ASSIGNMENT.sub(r"\1<REDACTED>", value)
    return value


def _validate_port(value: int | None) -> int | None:
    """校验 UDP 端口范围。"""

    if value is not None and not 1 <= value <= 65535:
        raise ValueError("port must be between 1 and 65535")
    return value


def _validate_cidrs(values: list[str]) -> list[str]:
    """校验 CIDR 字段，避免无效地址进入部署计划。"""

    normalized = []
    for value in values:
        cidr = value.strip()
        if "/" not in cidr:
            raise ValueError("CIDR value must contain prefix length")
        if any(char.isspace() or ord(char) < 0x21 or ord(char) == 0x7F for char in cidr) or "%" in cidr:
            raise ValueError("CIDR value must not contain control characters or IPv6 zones")
        try:
            ipaddress.ip_network(cidr, strict=False)
        except ValueError as exc:
            raise ValueError(f"invalid CIDR value: {cidr}") from exc
        normalized.append(cidr)
    return normalized


def _validate_ipv4_address(value: str) -> str:
    """校验字段必须是 IPv4 字面量地址。"""

    cleaned = value.strip()
    try:
        address = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise ValueError(f"invalid IPv4 address: {cleaned}") from exc
    if address.version != 4:
        raise ValueError("address must be IPv4")
    return cleaned


def _validate_ip_address(value: str) -> str:
    """校验字段必须是 IPv4 或 IPv6 字面量地址。"""

    cleaned = value.strip()
    try:
        ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise ValueError(f"invalid IP address: {cleaned}") from exc
    return cleaned


def _validate_optional_ipv4_address(value: str | None) -> str | None:
    """校验可选字段必须是 IPv4 字面量地址，空字符串归一为空。"""

    if value is None:
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    return _validate_ipv4_address(cleaned)


def _validate_optional_ip_address(value: str | None) -> str | None:
    """校验可选字段必须是 IP 字面量地址，空字符串归一为空。"""

    if value is None:
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    return _validate_ip_address(cleaned)


def _validate_linux_interface_name(value: str) -> str:
    """校验 Linux 接口名，避免超过内核限制或包含危险字符。"""

    cleaned = value.strip()
    if not cleaned:
        raise ValueError("interface name is required")
    if len(cleaned) > 15:
        raise ValueError("interface name must be 15 characters or fewer")
    if cleaned.startswith("-") or cleaned in {".", ".."} or not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", cleaned, flags=re.ASCII):
        raise ValueError("interface name contains unsupported characters")
    return cleaned


def _validate_gre_interface_name(value: str) -> str:
    """校验 GRE 接口名，遵循 Linux 上限并兼容 OpenWrt UCI 标识符。"""

    cleaned = value.strip()
    if not cleaned:
        raise ValueError("interface name is required")
    if len(cleaned) > 15:
        raise ValueError("interface name must be 15 characters or fewer")
    if cleaned.startswith("-") or not re.fullmatch(r"[A-Za-z0-9_-]+", cleaned, flags=re.ASCII):
        raise ValueError("interface name contains unsupported characters")
    return cleaned


def valid_ipv6_zone(value: str) -> bool:
    """IPv6 区域标识限定为本地接口名称。"""

    return (
        not value.startswith("-")
        and value not in {".", ".."}
        and re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", value, flags=re.ASCII) is not None
    )


def _validate_gre_outer_address(value: str) -> str:
    """校验 GRE 外层地址，并支持 IPv6 链路本地地址的 zone 标识。"""

    cleaned = value.strip()
    try:
        address = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise ValueError(f"invalid GRE outer address: {cleaned}") from exc
    scope_id = getattr(address, "scope_id", None)
    if scope_id is not None:
        if not valid_ipv6_zone(scope_id):
            raise ValueError("GRE IPv6 zone must be a valid interface name")
    return cleaned


def _validate_gre_key(value: str | None) -> str | None:
    """校验 GRE Key 为 32 位无符号整数。"""

    if value is None:
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    if not re.fullmatch(r"[0-9]{1,10}", cleaned):
        raise ValueError("GRE key must be a number")
    number = int(cleaned)
    if not 0 <= number <= 4294967295:
        raise ValueError("GRE key must be between 0 and 4294967295")
    return cleaned


def _validate_optional_http_url(value: str | None) -> str | None:
    """校验可选 http(s) URL，空字符串归一为空。"""

    if value is None:
        return None
    value = value.strip()
    if not value:
        return None
    if any(char.isspace() or ord(char) < 0x20 or ord(char) == 0x7F or char in "'\"\\" for char in value):
        raise ValueError("URL must not contain whitespace or quotes")
    parsed = urlparse(value)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("URL must be an HTTP(S) URL without credentials, query or fragment")
    try:
        if parsed.port is not None and not 1 <= parsed.port <= 65535:
            raise ValueError("URL port must be between 1 and 65535")
    except ValueError as exc:
        raise ValueError("URL port is invalid") from exc
    return value


def _validate_optional_asset_url(value: str | None) -> str | None:
    """校验可用于图片展示的 URL，支持站内绝对路径和 http(s) 地址。"""

    if value is None:
        return None
    value = value.strip()
    if not value:
        return None
    if any(char.isspace() or char in "'\"" for char in value):
        raise ValueError("URL must not contain whitespace or quotes")
    if value.startswith("/"):
        return value
    parsed = urlparse(value)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.netloc
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise ValueError("URL must be an absolute path or start with http:// or https://")
    return value


def _validate_endpoint_host(value: str | None) -> str | None:
    """端口单独传递，主机只允许域名、IPv4 或可带方括号和作用域的 IPv6。"""

    if value is None:
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    if len(cleaned) > 255:
        raise ValueError("endpoint host is too long")
    if ":" in cleaned or any(char in cleaned for char in "[]%"):
        address = cleaned[1:-1] if cleaned.startswith("[") and cleaned.endswith("]") else cleaned
        try:
            ipv6 = ipaddress.IPv6Address(address)
        except ValueError as exc:
            raise ValueError("invalid IPv6 address or embedded endpoint port") from exc
        if ipv6.scope_id is not None and not valid_ipv6_zone(ipv6.scope_id):
            raise ValueError("invalid IPv6 interface name")
        return address
    if not re.fullmatch(r"[A-Za-z0-9_.\-]+", cleaned, flags=re.ASCII):
        raise ValueError("endpoint host contains unsupported characters")
    labels = cleaned.removesuffix(".").split(".")
    if any(not label or len(label) > 63 or label.startswith("-") or label.endswith("-") for label in labels):
        raise ValueError("invalid endpoint host label")
    if len(labels) == 4 and all(label.isdecimal() for label in labels):
        return str(ipaddress.IPv4Address(cleaned))
    return cleaned


def _validate_wireguard_key(value: str | None, label: str) -> str | None:
    """拒绝会破坏 wg-quick 配置行的控制字符，同时保留导入测试和旧库兼容性。"""

    if value is None:
        return None
    if not value or len(value) > 128 or any(char.isspace() or ord(char) < 0x21 or ord(char) == 0x7F for char in value):
        raise ValueError(f"{label} contains unsupported characters")
    return value


def _validate_display_text(value: str | None, label: str) -> str | None:
    """Normalize operator-visible text and reject control characters.

    These fields are copied into logs and topology responses.  Keeping control
    characters out prevents log-line injection while preserving normal Unicode
    names and hostnames.
    """

    if value is None:
        return None
    cleaned = value.strip()
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in cleaned):
        raise ValueError(f"{label} must not contain control characters")
    return cleaned
