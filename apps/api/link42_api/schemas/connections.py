"""统一连接视图与 GRE 单端、双端配置。"""

from __future__ import annotations

from typing import Annotated, Any, Literal

from pydantic import AfterValidator, BaseModel, Field, field_validator

from .monitoring import LinkMonitorSummary
from .validation import (
    PositiveId,
    _read_object,
    _read_string_list,
    _validate_cidrs,
    _validate_gre_interface_name,
    _validate_gre_key,
    _validate_gre_outer_address,
)


class ConnectionProtocolRead(BaseModel):
    """前端可创建的连接协议描述。"""

    type: str
    label: str
    description: str
    managed: bool = True
    warnings: list[str] = Field(default_factory=list)


class ConnectionEndpointRead(BaseModel):
    """通用连接单端详情响应。"""

    id: int
    endpoint_ref: str
    node_id: int
    node_name: str | None = None
    role: str
    interface_name: str
    tunnel_ips: list[str] = Field(default_factory=list)
    mtu: int | None = None
    routes: list[str] = Field(default_factory=list)
    runtime_status: str
    protocol_config: dict[str, Any] = Field(default_factory=dict)
    last_error: str | None = None
    monitor_summary: LinkMonitorSummary | None = None

    @field_validator("tunnel_ips", "routes", mode="before")
    @classmethod
    def normalize_legacy_endpoint_lists(cls, value: Any) -> list[str]:
        return _read_string_list(value)

    @field_validator("protocol_config", mode="before")
    @classmethod
    def normalize_legacy_protocol_config(cls, value: Any) -> dict[str, Any]:
        return _read_object(value)


class ConnectionRead(BaseModel):
    """通用连接详情响应。"""

    id: int
    connection_ref: str
    revision: str | None = None
    protocol_type: str
    protocol_label: str
    name: str
    source: str
    managed: bool
    status: str
    endpoints: list[ConnectionEndpointRead]
    warnings: list[str] = Field(default_factory=list)


GreName = Annotated[str, Field(min_length=1, max_length=15), AfterValidator(_validate_gre_interface_name)]
GreOuterAddress = Annotated[str, AfterValidator(_validate_gre_outer_address)]
GreTunnelAddresses = Annotated[list[str], Field(min_length=1, max_length=128), AfterValidator(_validate_cidrs)]
GreRoutes = Annotated[list[str], Field(max_length=256), AfterValidator(_validate_cidrs)]


class _GreOptions(BaseModel):
    """单端、双端和局部编辑共用同一组 GRE 参数约束。"""

    mtu: int | None = Field(default=None, ge=576, le=9000)
    gre_key: str | None = None
    ttl: int | None = Field(default=None, ge=1, le=255)
    pmtudisc: bool = True
    encaplimit: int | None = Field(default=None, ge=0, le=255)
    risk_accepted: bool = False

    _key_validator = field_validator("gre_key")(_validate_gre_key)


class GreManagedConnectionUpdate(_GreOptions):
    """更新受管 GRE 连接的两端配置。"""

    local_interface_name: GreName
    peer_interface_name: GreName
    local_outer_ip: GreOuterAddress
    peer_outer_ip: GreOuterAddress
    local_bind_ip: GreOuterAddress | None = None
    local_remote_ip: GreOuterAddress | None = None
    peer_bind_ip: GreOuterAddress | None = None
    peer_remote_ip: GreOuterAddress | None = None
    local_tunnel_ips: GreTunnelAddresses
    peer_tunnel_ips: GreTunnelAddresses
    local_routes: GreRoutes = Field(default_factory=list)
    peer_routes: GreRoutes = Field(default_factory=list)

    @field_validator("local_bind_ip", "local_remote_ip", "peer_bind_ip", "peer_remote_ip", mode="before")
    @classmethod
    def empty_address_is_absent(cls, value: Any) -> Any:
        return None if isinstance(value, str) and not value.strip() else value


class GreManagedConnectionCreate(GreManagedConnectionUpdate):
    """创建时指定远端节点。后续编辑不能把已部署的端点迁移到另一节点。"""

    protocol_type: Literal["gre"] = "gre"
    peer_node_id: PositiveId


class GreManualConnectionCreate(_GreOptions):
    """创建只由当前节点管理一端的 GRE 连接。"""

    protocol_type: Literal["gre"] = "gre"
    interface_name: GreName
    peer_interface_name: GreName | None = None
    outer_local_ip: GreOuterAddress
    outer_remote_ip: GreOuterAddress
    tunnel_ips: GreTunnelAddresses
    peer_tunnel_ips: Annotated[list[str], AfterValidator(_validate_cidrs)] = Field(default_factory=list, max_length=128)
    routes: GreRoutes = Field(default_factory=list)

    @field_validator("peer_interface_name", mode="before")
    @classmethod
    def empty_name_is_absent(cls, value: Any) -> Any:
        return None if isinstance(value, str) and not value.strip() else value


class GreManualConnectionUpdate(GreManualConnectionCreate):
    """更新仅管理当前节点一端的 GRE 连接请求。"""
