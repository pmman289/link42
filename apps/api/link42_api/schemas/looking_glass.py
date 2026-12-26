"""第三方查询、访问令牌及 Unix 时间戳响应。"""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field, field_serializer, field_validator

from .validation import (
    _read_object,
    _validate_display_text,
    normalize_database_datetime,
    serialize_utc_timestamp,
    valid_ipv6_zone,
)

LOOKING_GLASS_TARGET_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}\.?$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.?$"
)
LOOKING_GLASS_BIRD_PROTOCOL_NAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.:-]{0,63}$")
MIN_BGP_ASN = 1
MAX_BGP_ASN = 4294967295


def normalize_looking_glass_target(value: str) -> str:
    """规范化第三方诊断目标，允许 IP 或普通域名。"""

    cleaned = value.strip()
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


def normalize_bird_protocol_name(value: str) -> str:
    """规范化 BIRD 协议名称，只允许 birdc 固定参数可安全接收的标识符。"""

    cleaned = value.strip()
    if LOOKING_GLASS_BIRD_PROTOCOL_NAME_RE.fullmatch(cleaned):
        return cleaned
    raise ValueError("protocol_name must use 1-64 characters: letters, numbers, _, ., :, -")


def normalize_bgp_asn(value: int | str) -> int:
    """规范化第三方 BIRD ASN 查询参数，只允许 32 位 BGP ASN。"""

    text = str(value).strip()
    if not re.fullmatch(r"[0-9]{1,10}", text):
        raise ValueError("asn must be an integer between 1 and 4294967295")
    parsed = int(text)
    if MIN_BGP_ASN <= parsed <= MAX_BGP_ASN:
        return parsed
    raise ValueError("asn must be an integer between 1 and 4294967295")


def _token_name(value: str | None) -> str | None:
    if value is None:
        return None
    cleaned = _validate_display_text(value, "token name")
    if not cleaned:
        raise ValueError("token name is required")
    return cleaned


class IntegrationApiTokenCreate(BaseModel):
    """创建第三方 Looking Glass API Token 请求。"""

    name: str = Field(min_length=1, max_length=120)
    scopes: list[str] = Field(min_length=1, max_length=32)
    expires_at: datetime | None = None

    _name_validator = field_validator("name")(_token_name)

    @field_validator("expires_at")
    @classmethod
    def normalize_expiry(cls, value: datetime | None) -> datetime | None:
        return normalize_database_datetime(value)

    @field_validator("scopes")
    @classmethod
    def validate_scopes(cls, values: list[str]) -> list[str]:
        """校验第三方 Token 权限范围只包含 Looking Glass 允许项。"""

        allowed = {"looking_glass.nodes.read", "looking_glass.bird.route"}
        cleaned = sorted({value.strip() for value in values if value.strip()})
        invalid = [value for value in cleaned if value not in allowed]
        if invalid:
            raise ValueError("unsupported permission scope")
        if not cleaned:
            raise ValueError("at least one scope is required")
        return cleaned


class IntegrationApiTokenUpdate(BaseModel):
    """更新第三方 Looking Glass API Token 元数据请求。"""

    name: str | None = Field(default=None, min_length=1, max_length=120)
    scopes: list[str] | None = Field(default=None, min_length=1, max_length=32)
    enabled: bool | None = None
    expires_at: datetime | None = None

    _name_validator = field_validator("name")(_token_name)

    @field_validator("expires_at")
    @classmethod
    def normalize_expiry(cls, value: datetime | None) -> datetime | None:
        return normalize_database_datetime(value)

    @field_validator("scopes")
    @classmethod
    def validate_optional_scopes(cls, values: list[str] | None) -> list[str] | None:
        """校验可选权限范围，未传时不修改。"""

        if values is None:
            return None
        return IntegrationApiTokenCreate.validate_scopes(values)


class IntegrationApiTokenRead(BaseModel):
    """第三方 Looking Glass API Token 元数据响应，不包含明文 Token。"""

    id: int
    name: str
    token_prefix: str
    token_hint: str
    scopes: list[str]
    enabled: bool
    expires_at: datetime | None = None
    last_used_at: datetime | None = None
    last_used_ip: str | None = None
    created_at: datetime
    updated_at: datetime
    revoked_at: datetime | None = None

    model_config = {"from_attributes": True}


class IntegrationApiTokenCreateResult(IntegrationApiTokenRead):
    """创建或轮换 Token 响应，只有本响应包含明文 Token。"""

    token: str = Field(repr=False)


class IntegrationApiTokenList(BaseModel):
    """第三方 Looking Glass API Token 列表响应。"""

    items: list[IntegrationApiTokenRead]


class LookingGlassNodeIps(BaseModel):
    """Looking Glass 节点 IP 信息响应。"""

    management_ip: str | None = None
    public_ip: str | None = None
    endpoint_ips: list[str] = Field(default_factory=list)


class LookingGlassNodeCapabilities(BaseModel):
    """Looking Glass 节点能力响应。"""

    bird: bool = False
    bird_route_lookup: bool = False
    bird_routes_by_origin_as: bool = False
    bird_protocols: bool = False
    ping: bool = False
    traceroute: bool = False


class LookingGlassNodeRead(BaseModel):
    """Looking Glass 节点信息响应。"""

    node_ref: str
    name: str
    region: str | None = None
    online: bool
    last_seen_at: datetime | None = None
    ips: LookingGlassNodeIps
    capabilities: LookingGlassNodeCapabilities

    @field_serializer("last_seen_at")
    def serialize_last_seen_at(self, value: datetime | None) -> int | None:
        """让第三方节点接口返回时间戳，避免调用方解析时区。"""

        return serialize_utc_timestamp(value)


class LookingGlassNodeList(BaseModel):
    """Looking Glass 节点列表响应。"""

    items: list[LookingGlassNodeRead]
    next_cursor: str | None = None


class LookingGlassRouteLookupRequest(BaseModel):
    """Looking Glass BIRD 路由查询请求。"""

    ip: str

    @field_validator("ip")
    @classmethod
    def validate_ip(cls, value: str) -> str:
        """校验查询目标必须是 IPv4 或 IPv6 字面量。"""

        cleaned = value.strip()
        try:
            return str(ipaddress.ip_address(cleaned))
        except ValueError as exc:
            raise ValueError("ip must be a valid IPv4 or IPv6 address") from exc


class LookingGlassRoutesByOriginAsRequest(BaseModel):
    """Looking Glass BIRD ASN 路由查询请求。"""

    asn: int

    @field_validator("asn", mode="before")
    @classmethod
    def validate_asn(cls, value: int | str) -> int:
        """校验 ASN 必须是 1 到 4294967295 的整数。"""

        return normalize_bgp_asn(value)


class LookingGlassProtocolDetailRequest(BaseModel):
    """Looking Glass BIRD 协议详情查询请求。"""

    protocol_name: str

    @field_validator("protocol_name")
    @classmethod
    def validate_protocol_name(cls, value: str) -> str:
        """校验 BIRD 协议名不能包含空白、shell 控制符或超长内容。"""

        return normalize_bird_protocol_name(value)


class LookingGlassPingRequest(BaseModel):
    """Looking Glass ping 查询请求。"""

    target: str
    count: int = Field(default=4, ge=1, le=10)
    per_probe_timeout_seconds: int = Field(default=2, ge=1, le=10)

    @field_validator("target")
    @classmethod
    def validate_target(cls, value: str) -> str:
        """校验 ping 目标必须是 IP 或普通域名。"""

        return normalize_looking_glass_target(value)


class LookingGlassTracerouteRequest(BaseModel):
    """Looking Glass traceroute 查询请求。"""

    target: str
    max_hops: int = Field(default=30, ge=1, le=64)
    wait_seconds: int = Field(default=3, ge=1, le=10)
    queries: int = Field(default=3, ge=1, le=5)

    @field_validator("target")
    @classmethod
    def validate_target(cls, value: str) -> str:
        """校验 traceroute 目标必须是 IP 或普通域名。"""

        return normalize_looking_glass_target(value)


class LookingGlassQueryError(BaseModel):
    """Looking Glass 查询错误响应体。"""

    code: str
    message: str


class LookingGlassQueryRead(BaseModel):
    """Looking Glass 查询状态和结果响应。"""

    query_id: str
    status: str
    node_ref: str
    operation: str
    request: dict[str, Any]
    created_at: datetime
    started_at: datetime | None = None
    finished_at: datetime | None = None
    deadline_at: datetime | None = None
    expires_at: datetime | None = None
    result: dict[str, Any] | None = None
    error: LookingGlassQueryError | None = None

    @field_validator("request", mode="before")
    @classmethod
    def normalize_legacy_request(cls, value: Any) -> dict[str, Any]:
        """旧库中的非对象请求统一为空对象，避免响应序列化失败。"""

        return _read_object(value)

    @field_validator("result", mode="before")
    @classmethod
    def normalize_legacy_result(cls, value: Any) -> dict[str, Any] | None:
        """旧库中的非对象结果统一为空对象。"""

        return _read_object(value) if value is not None else None

    @field_serializer("created_at", "started_at", "finished_at", "deadline_at", "expires_at")
    def serialize_query_datetime(self, value: datetime | None) -> int | None:
        """让第三方查询接口返回时间戳，避免调用方解析时区。"""

        return serialize_utc_timestamp(value)
