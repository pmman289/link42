"""拓扑布局、节点和有方向的链路。"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field, field_validator

from .monitoring import LinkMonitorSummary
from .validation import _read_object, _read_string_list


class TopologyPositionUpdate(BaseModel):
    """更新拓扑节点位置请求。"""

    x: float | None = None
    y: float | None = None
    locked: bool | None = None


class TopologyNode(BaseModel):
    """拓扑图节点响应。"""

    id: int
    name: str
    status: str
    hostname: str | None = None
    region: str | None = None
    endpoint_ips: list[str] = Field(default_factory=list)
    topology_endpoint: str | None = None
    agent_version: str | None = None
    agent_platform: dict[str, Any] = Field(default_factory=dict)
    topology_x: float | None = None
    topology_y: float | None = None
    topology_locked: bool = False

    @field_validator("endpoint_ips", mode="before")
    @classmethod
    def normalize_legacy_endpoint_ips(cls, value: Any) -> list[str]:
        return _read_string_list(value)

    @field_validator("agent_platform", mode="before")
    @classmethod
    def normalize_legacy_platform(cls, value: Any) -> dict[str, Any]:
        return _read_object(value)


class TopologyEdge(BaseModel):
    """拓扑图链路响应。"""

    id: str
    connection_ref: str | None = None
    protocol_type: str = "wireguard"
    protocol_label: str = "WireGuard"
    local_node_id: int
    peer_node_id: int
    local_interface_id: int
    peer_interface_id: int
    local_interface_name: str
    peer_interface_name: str
    local_status: str
    peer_status: str
    middleware_type: str | None = None
    local_monitor: LinkMonitorSummary | None = None
    peer_monitor: LinkMonitorSummary | None = None


class TopologyRead(BaseModel):
    """拓扑图完整响应。"""

    nodes: list[TopologyNode]
    edges: list[TopologyEdge]
