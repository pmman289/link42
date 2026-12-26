"""WireGuard 单端配置、双端连接、接管和差异预览。"""

from __future__ import annotations

import ipaddress
from datetime import datetime
from typing import Annotated, Any, Literal

from link42_common.connection_types import validate_udp2raw_password
from pydantic import AfterValidator, BaseModel, Field, field_validator, model_validator

from .monitoring import LinkMonitorSummary
from .validation import (
    PositiveId,
    _read_object,
    _read_string_list,
    _validate_cidrs,
    _validate_endpoint_host,
    _validate_linux_interface_name,
    _validate_port,
    _validate_wireguard_key,
    redact_wireguard_response_secrets,
)


def _wireguard_line(value: str) -> str:
    """单值字段只能占据一行，防止输入改变 wg-quick 文件结构。"""

    if any(ord(char) < 32 or ord(char) == 127 for char in value) or len(value.splitlines()) > 1:
        raise ValueError("WireGuard value must be a single line")
    return value


def _wireguard_options(value: str) -> str:
    """允许高级选项和注释，段落和密钥统一由结构化字段管理。"""

    if "\x00" in value:
        raise ValueError("WireGuard custom options must not contain NUL")
    for line in value.splitlines():
        option = line.strip()
        name = option.partition("=")[0].strip().lower()
        if option.startswith("[") or name in {"privatekey", "presharedkey", "publickey"}:
            raise ValueError("WireGuard custom options must not contain sections or keys")
    return value


WireGuardLine = Annotated[str, AfterValidator(_wireguard_line)]
WireGuardOptions = Annotated[str, Field(max_length=65536), AfterValidator(_wireguard_options)]


class _WireGuardSettings(BaseModel):
    """手动接口和托管连接共用的基础设置。"""

    mtu: int | None = Field(default=1420, ge=576, le=9000)
    table_name: WireGuardLine | None = Field(default=None, max_length=64)


class PeerCreate(BaseModel):
    """创建 WireGuard Peer 请求。"""

    name: str | None = Field(default=None, max_length=80)
    public_key: str = Field(min_length=1)
    preshared_key: str | None = None
    clear_preshared_key: bool = False
    endpoint_host: str | None = None
    endpoint_port: int | None = None
    allowed_ips: list[str] = Field(default_factory=list, max_length=256)
    persistent_keepalive: int | None = None
    peer_custom_config: WireGuardOptions | None = None

    @field_validator("endpoint_port")
    @classmethod
    def validate_endpoint_port(cls, value: int | None) -> int | None:
        """校验 Endpoint 端口范围。"""

        return _validate_port(value)

    @field_validator("public_key", "preshared_key")
    @classmethod
    def validate_keys(cls, value: str | None) -> str | None:
        """校验 Peer 密钥不会注入额外配置行。"""

        return _validate_wireguard_key(value, "WireGuard key")

    @field_validator("endpoint_host")
    @classmethod
    def validate_endpoint_host(cls, value: str | None) -> str | None:
        """校验 WireGuard Endpoint 主机。"""

        return _validate_endpoint_host(value)

    @field_validator("persistent_keepalive")
    @classmethod
    def validate_keepalive(cls, value: int | None) -> int | None:
        """校验 keepalive 范围。"""

        if value is not None and not 0 <= value <= 65535:
            raise ValueError("persistent_keepalive must be between 0 and 65535")
        return value

    @field_validator("allowed_ips")
    @classmethod
    def validate_allowed_ips(cls, values: list[str]) -> list[str]:
        """校验 AllowedIPs 应包含 CIDR 前缀。"""

        return _validate_cidrs(values)

    @model_validator(mode="after")
    def validate_endpoint(self) -> PeerCreate:
        """手动对端的入口地址和端口需成对出现，避免渲染时静默丢弃。"""

        if (self.endpoint_host is None) != (self.endpoint_port is None):
            raise ValueError("endpoint host and port must be supplied together")
        return self


class _InterfaceFields(_WireGuardSettings):
    """手动创建和修改单个 WireGuard 接口共用的字段。"""

    name: str = Field(min_length=1, max_length=32)
    tunnel_ips: list[str] = Field(default_factory=list, max_length=128)
    listen_port: int | None = None
    private_key: str | None = None
    public_key: str | None = None
    dns: list[WireGuardLine] = Field(default_factory=list, max_length=64)
    interface_custom_config: WireGuardOptions | None = None

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        """校验 WireGuard 接口名符合 Linux IFNAMSIZ 和文件路径限制。"""

        return _validate_linux_interface_name(value)

    @field_validator("listen_port")
    @classmethod
    def validate_listen_port(cls, value: int | None) -> int | None:
        """校验监听端口范围。"""

        return _validate_port(value)

    @field_validator("tunnel_ips")
    @classmethod
    def validate_tunnel_ips(cls, values: list[str]) -> list[str]:
        """校验接口地址应包含 CIDR 前缀。"""

        return _validate_cidrs(values)

    @field_validator("private_key", "public_key")
    @classmethod
    def validate_keys(cls, value: str | None) -> str | None:
        """校验接口密钥不会注入额外配置行。"""

        return _validate_wireguard_key(value, "WireGuard key")


class InterfaceCreate(_InterfaceFields):
    """创建接口时可选地在同一事务内写入唯一对端。"""

    table_name: WireGuardLine | None = Field(default="off", max_length=64)
    peer: PeerCreate | None = None


class InterfaceUpdate(_InterfaceFields):
    """更新已有的单个 WireGuard 接口。"""

    clear_private_key: bool = False


class _ManagedLinkFields(_WireGuardSettings):
    """双端受管 WireGuard 连接共用的参数和校验。"""

    local_interface_name: str = Field(min_length=1, max_length=32)
    peer_interface_name: str | None = Field(default=None, min_length=1, max_length=32)
    local_tunnel_ips: list[str] = Field(min_length=1, max_length=128)
    peer_tunnel_ips: list[str] = Field(min_length=1, max_length=128)
    local_allowed_ips: list[str] | None = Field(default=None, max_length=256)
    peer_allowed_ips: list[str] | None = Field(default=None, max_length=256)
    local_endpoint_host: str | None = Field(default=None, max_length=255)
    local_endpoint_port: int | None = None
    peer_endpoint_host: str | None = Field(default=None, max_length=255)
    peer_endpoint_port: int | None = None
    local_listen_port: int | None = None
    peer_listen_port: int | None = None
    persistent_keepalive: int | None = 25
    local_interface_custom_config: WireGuardOptions | None = None
    local_peer_custom_config: WireGuardOptions | None = None
    peer_interface_custom_config: WireGuardOptions | None = None
    peer_peer_custom_config: WireGuardOptions | None = None
    udp2raw: Udp2RawMiddlewareConfig | None = None
    mimic: MimicMiddlewareConfig | None = None

    @field_validator("local_interface_name", "peer_interface_name")
    @classmethod
    def validate_interface_names(cls, value: str | None) -> str | None:
        """校验受管 WireGuard 双端接口名。"""

        return _validate_linux_interface_name(value) if value is not None else None

    @field_validator("local_endpoint_host", "peer_endpoint_host")
    @classmethod
    def validate_endpoint_hosts(cls, value: str | None) -> str | None:
        """校验受管 WireGuard Endpoint 主机。"""

        return _validate_endpoint_host(value)

    @field_validator("local_endpoint_port", "peer_endpoint_port", "local_listen_port", "peer_listen_port")
    @classmethod
    def validate_listen_port(cls, value: int | None) -> int | None:
        """校验双方 Endpoint 和监听端口范围。"""

        return _validate_port(value)

    @field_validator("persistent_keepalive")
    @classmethod
    def validate_keepalive(cls, value: int | None) -> int | None:
        """校验 keepalive 范围。"""

        if value is not None and not 0 <= value <= 65535:
            raise ValueError("persistent_keepalive must be between 0 and 65535")
        return value

    @field_validator("local_tunnel_ips", "peer_tunnel_ips")
    @classmethod
    def validate_tunnel_ips(cls, values: list[str]) -> list[str]:
        """校验双方接口地址应包含 CIDR 前缀。"""

        return _validate_cidrs(values)

    @field_validator("local_allowed_ips", "peer_allowed_ips")
    @classmethod
    def validate_allowed_ips(cls, values: list[str] | None) -> list[str] | None:
        """校验双方 Peer AllowedIPs 应包含 CIDR 前缀。"""

        return _validate_cidrs(values or []) if values is not None else None


class ManagedLinkCreate(_ManagedLinkFields):
    """创建受管连接，允许自动命名对端接口或替换已导入配置。"""

    peer_node_id: PositiveId
    table_name: WireGuardLine | None = Field(default="off", max_length=64)
    replace_local_interface_id: PositiveId | None = None
    replace_peer_interface_id: PositiveId | None = None
    force_endpoint_mismatch: bool = False


class ManagedLinkUpdate(_ManagedLinkFields):
    """更新受管连接时必须明确对端接口名。"""

    peer_interface_name: str = Field(min_length=1, max_length=32)


class InterfaceRead(BaseModel):
    """WireGuard 接口详情响应。"""

    id: int
    node_id: int
    name: str
    tunnel_ips: list[str]
    listen_port: int | None
    has_private_key: bool = False
    revision: str | None = None
    node_config_owned: bool | None = None
    public_key: str | None
    mtu: int | None
    table_name: str | None
    dns: list[str]
    interface_custom_config: str | None = None
    source: str
    managed: bool
    enabled: bool
    runtime_status: str
    import_path: str | None
    primary_peer_endpoint_host: str | None = None
    primary_peer_endpoint_port: int | None = None
    primary_peer_allowed_ips: list[str] = Field(default_factory=list)
    monitor_summary: LinkMonitorSummary | None = None
    warnings: list[str]

    model_config = {"from_attributes": True}

    @field_validator("tunnel_ips", "dns", "primary_peer_allowed_ips", "warnings", mode="before")
    @classmethod
    def normalize_legacy_interface_lists(cls, value: Any) -> list[str]:
        return _read_string_list(value)

    _hide_secrets = field_validator("interface_custom_config", "warnings")(redact_wireguard_response_secrets)


class PeerRead(BaseModel):
    """WireGuard Peer 详情响应。"""

    id: int
    interface_id: int
    peer_node_id: int | None
    peer_interface_id: int | None
    name: str | None
    public_key: str
    has_preshared_key: bool = False
    endpoint_host: str | None
    endpoint_port: int | None
    allowed_ips: list[str]
    persistent_keepalive: int | None
    source: str
    enabled: bool
    peer_custom_config: str | None = None
    warnings: list[str]

    model_config = {"from_attributes": True}

    @field_validator("allowed_ips", "warnings", mode="before")
    @classmethod
    def normalize_legacy_peer_lists(cls, value: Any) -> list[str]:
        return _read_string_list(value)

    _hide_secrets = field_validator("peer_custom_config", "warnings")(redact_wireguard_response_secrets)


class Udp2RawMiddlewareConfig(BaseModel):
    """udp2raw 中间层配置。"""

    enabled: bool = False
    server_side: str = "peer"
    server_listen_host: str = "0.0.0.0"
    server_connect_host: str | None = None
    server_listen_port: int | None = None
    server_forward_host: str | None = None
    server_forward_port: int | None = None
    client_listen_host: str = "127.0.0.1"
    client_listen_port: int | None = None
    raw_mode: str = "faketcp"
    cipher_mode: str = "xor"
    auth_mode: str = "md5"
    password: str | None = Field(default=None, max_length=999, repr=False)
    auto_rule: bool = True

    @field_validator("server_side")
    @classmethod
    def validate_server_side(cls, value: str) -> str:
        """校验 udp2raw server 所在端。"""

        if value not in ["local", "peer"]:
            raise ValueError("server_side must be local or peer")
        return value

    @field_validator("server_listen_port", "server_forward_port", "client_listen_port")
    @classmethod
    def validate_udp2raw_ports(cls, value: int | None) -> int | None:
        """校验 udp2raw 相关端口范围。"""

        return _validate_port(value)

    @field_validator("server_listen_host", "server_connect_host", "server_forward_host", "client_listen_host")
    @classmethod
    def validate_udp2raw_ip(cls, value: str | None) -> str | None:
        """校验 udp2raw 地址字段必须是 IP 字面量。"""

        if value is None or not value.strip():
            return value
        try:
            address = ipaddress.ip_address(value.strip())
        except ValueError as exc:
            raise ValueError("udp2raw ip fields must be IPv4 or IPv6 addresses, not domain names") from exc
        scope_id = getattr(address, "scope_id", None)
        if scope_id is not None:
            _validate_linux_interface_name(scope_id)
        return value.strip()

    @field_validator("password")
    @classmethod
    def validate_password(cls, value: str | None) -> str | None:
        """udp2raw 实例配置按行读取，口令不能插入控制字符。"""

        return validate_udp2raw_password(value) if value is not None else None

    @field_validator("raw_mode")
    @classmethod
    def validate_raw_mode(cls, value: str) -> str:
        """校验 udp2raw raw-mode。"""

        if value not in ["faketcp", "udp", "icmp"]:
            raise ValueError("raw_mode must be faketcp, udp, or icmp")
        return value

    @field_validator("cipher_mode")
    @classmethod
    def validate_cipher_mode(cls, value: str) -> str:
        """校验 udp2raw cipher-mode。"""

        if value not in ["xor", "aes128cbc", "none"]:
            raise ValueError("cipher_mode must be xor, aes128cbc, or none")
        return value

    @field_validator("auth_mode")
    @classmethod
    def validate_auth_mode(cls, value: str) -> str:
        """校验 udp2raw auth-mode。"""

        if value not in ["hmac_sha1", "md5", "crc32", "simple", "none"]:
            raise ValueError("auth_mode must be hmac_sha1, md5, crc32, simple, or none")
        return value


class MimicMiddlewareConfig(BaseModel):
    """mimic 中间层配置。"""

    enabled: bool = False
    local_bind_interface: str | None = None
    peer_bind_interface: str | None = None
    xdp_mode: str = "skb"
    link_type: Literal["eth", "none"] = "eth"
    handshake_interval: int | None = None
    keepalive_interval: int | None = None
    padding: int | None = None

    @field_validator("local_bind_interface", "peer_bind_interface")
    @classmethod
    def validate_interface_name(cls, value: str | None) -> str | None:
        """校验 mimic 绑定接口名。"""

        if value is None or not value.strip():
            return None
        return _validate_linux_interface_name(value)

    @field_validator("xdp_mode")
    @classmethod
    def validate_xdp_mode(cls, value: str) -> str:
        """校验 mimic XDP 模式。"""

        if value not in ["auto", "native", "skb"]:
            raise ValueError("xdp_mode must be auto, native, or skb")
        return value

    @field_validator("handshake_interval", "keepalive_interval")
    @classmethod
    def validate_optional_non_negative(cls, value: int | None) -> int | None:
        """校验 mimic 可选时间参数不能为负数。"""

        if value is not None and value < 0:
            raise ValueError("mimic numeric options must be non-negative")
        return value

    @field_validator("padding")
    @classmethod
    def validate_padding(cls, value: int | None) -> int | None:
        """校验 mimic padding 范围。"""

        if value is not None and not 0 <= value <= 16:
            raise ValueError("mimic padding must be between 0 and 16")
        return value


class ManagedLinkCreateResult(BaseModel):
    """创建受管连接响应。"""

    local_interface: InterfaceRead
    peer_interface: InterfaceRead

    model_config = {"from_attributes": True}


class ManagedLinkRead(BaseModel):
    """受管连接详情响应。"""

    local_interface: InterfaceRead
    peer_interface: InterfaceRead
    local_peer: PeerRead
    peer_peer: PeerRead
    local_endpoint_host: str | None = None
    local_endpoint_port: int | None = None
    peer_endpoint_host: str | None = None
    peer_endpoint_port: int | None = None
    middleware: dict[str, Any] | None = None

    model_config = {"from_attributes": True}


class ImportCandidateRead(BaseModel):
    """Agent 扫描出的可导入 wg-quick 配置响应。"""

    id: int
    node_id: int
    path: str
    interface_name: str
    warnings: list[str]
    imported: bool

    model_config = {"from_attributes": True}

    @field_validator("warnings", mode="before")
    @classmethod
    def normalize_legacy_warnings(cls, value: Any) -> list[str]:
        return _read_string_list(value)

    _hide_secrets = field_validator("warnings")(redact_wireguard_response_secrets)


class ImportRequest(BaseModel):
    """导入候选 WireGuard 配置请求。"""

    candidate_id: PositiveId


class ChangePlanRead(BaseModel):
    """部署变更计划响应。"""

    id: int
    title: str
    status: str
    summary: str
    affected_node_ids: list[int]
    diff: str
    confirmed_at: datetime | None
    task_status: str | None = None
    task_result: dict[str, Any] | None = None

    model_config = {"from_attributes": True}

    @field_validator("affected_node_ids", mode="before")
    @classmethod
    def normalize_legacy_node_ids(cls, value: Any) -> list[int]:
        if not isinstance(value, list):
            return []
        return [item for item in value if isinstance(item, int) and not isinstance(item, bool)]

    @field_validator("task_result", mode="before")
    @classmethod
    def normalize_legacy_task_result(cls, value: Any) -> dict[str, Any] | None:
        return _read_object(value) if value is not None else None

    @field_validator("diff", mode="before")
    @classmethod
    def redact_diff_secrets(cls, value: object) -> str:
        """隐藏部署 diff 中的 WireGuard 私钥和预共享密钥正文。"""

        return str(redact_wireguard_response_secrets(str(value or "")))

    @field_validator("task_result", mode="before")
    @classmethod
    def redact_task_result_secrets(cls, value: Any) -> Any:
        """隐藏部署任务结果中回显的 WireGuard 密钥。"""

        return redact_wireguard_response_secrets(value)
