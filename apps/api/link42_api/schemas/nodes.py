"""节点资料、固定地址与离线退役确认。"""

from __future__ import annotations

import ipaddress
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field, field_validator

from .validation import (
    _read_object,
    _read_string_list,
    _validate_display_text,
    _validate_endpoint_host,
    _validate_optional_http_url,
)


def _validate_internal_ipv4s(values: list[str]) -> list[str]:
    result = []
    for value in values:
        address = ipaddress.ip_interface(value.strip())
        if not isinstance(address, ipaddress.IPv4Interface) or address.network.prefixlen != 32:
            raise ValueError("节点固定内网地址必须是 IPv4 /32")
        normalized = str(address)
        if normalized in result:
            raise ValueError("节点固定内网地址重复")
        result.append(normalized)
    return result


class _NodeFields(BaseModel):
    """新建节点和局部编辑共用地址、显示文本和代理地址校验。"""

    internal_ipv4s: list[str] = Field(default_factory=list, max_length=128)
    _internal_ipv4s_validator = field_validator("internal_ipv4s")(_validate_internal_ipv4s)

    hostname: str | None = Field(default=None, max_length=255)
    region: str | None = Field(default=None, max_length=80)
    management_ip: str | None = Field(default=None, max_length=64)
    public_ip: str | None = Field(default=None, max_length=64)
    topology_endpoint: str | None = Field(default=None, max_length=255)
    github_proxy_url: str | None = Field(default=None, max_length=500)

    @field_validator("name", check_fields=False)
    @classmethod
    def validate_name(cls, value: str) -> str:
        cleaned = _validate_display_text(value, "node name") or ""
        if not cleaned:
            raise ValueError("node name is required")
        return cleaned

    @field_validator("hostname", "region", "management_ip", "public_ip", "topology_endpoint")
    @classmethod
    def validate_display_fields(cls, value: str | None) -> str | None:
        return _validate_display_text(value, "node field")

    @field_validator("endpoint_ips", check_fields=False)
    @classmethod
    def validate_endpoint_ips(cls, values: list[str]) -> list[str]:
        """清洗节点入口地址并拒绝空值和配置控制字符。"""

        normalized = [_validate_endpoint_host(value) for value in values]
        if any(value is None for value in normalized):
            raise ValueError("endpoint address is required")
        return [value for value in normalized if value is not None]

    @field_validator("github_proxy_url")
    @classmethod
    def validate_github_proxy_url(cls, value: str | None) -> str | None:
        """校验节点 GitHub 代理地址。"""

        return _validate_optional_http_url(value)


class NodeCreate(_NodeFields):
    """创建节点请求。"""

    name: str = Field(min_length=1, max_length=80)
    endpoint_ips: list[str] = Field(min_length=1, max_length=32)


class NodeUpdate(_NodeFields):
    """仅更新已提交的字段。名称和地址列表可省略，但不能清空。"""

    name: str | None = Field(default=None, min_length=1, max_length=80)
    endpoint_ips: list[str] | None = Field(default=None, min_length=1, max_length=32)

    @field_validator("name", "endpoint_ips", mode="before")
    @classmethod
    def reject_required_field_null(cls, value: Any) -> Any:
        if value is None:
            raise ValueError("field must not be null")
        return value


class NodeRead(BaseModel):
    """节点详情响应。"""

    internal_ipv4s: list[str] = Field(default_factory=list)
    id: int
    name: str
    hostname: str | None
    region: str | None = None
    management_ip: str | None
    public_ip: str | None
    endpoint_ips: list[str]
    topology_endpoint: str | None = None
    github_proxy_url: str | None = None
    topology_x: float | None = None
    topology_y: float | None = None
    topology_locked: bool = False
    agent_version: str | None = None
    agent_protocol_version: int | None = None
    agent_capabilities: list[str] = Field(default_factory=list)
    agent_platform: dict[str, Any] = Field(default_factory=dict)
    agent_update_status: str | None = None
    agent_last_error: str | None = None
    middleware_install_status: str | None = None
    status: str
    last_seen_at: datetime | None

    model_config = {"from_attributes": True}

    @field_validator("endpoint_ips", "agent_capabilities", mode="before")
    @classmethod
    def normalize_legacy_string_lists(cls, value: Any) -> list[str]:
        return _read_string_list(value)

    @field_validator("agent_platform", mode="before")
    @classmethod
    def normalize_legacy_platform(cls, value: Any) -> dict[str, Any]:
        return _read_object(value)


class NodeRetirementConfirmation(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    revision: str = Field(pattern=r"^[0-9a-f]{64}$")


class NodeRetirementPreview(NodeRetirementConfirmation):
    last_seen_at: datetime | None
    wireguard_count: int
    gre_count: int
    unfinished_tasks: int
    peer_nodes: list[str]


class NodeCreateResult(BaseModel):
    """创建节点响应，包含只返回一次的 Agent token。"""

    node: NodeRead
    agent_token: str
