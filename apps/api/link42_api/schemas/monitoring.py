"""监测目标、按方向聚合的读数和 Agent 采样协议。"""

from __future__ import annotations

import ipaddress
import math
from datetime import datetime
from typing import Annotated

from pydantic import AfterValidator, BaseModel, Field, field_validator

from .agent import AgentCredentials
from .validation import PatchField, PositiveId, _validate_display_text, normalize_database_datetime, valid_ipv6_zone


def _monitor_target(value: str) -> str:
    """仅接受 IP 字面量。IPv6 zone 必须是合法的本地接口名称。"""

    cleaned = value.strip()
    try:
        address = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise ValueError("monitor target must be an IPv4 or IPv6 address") from exc
    if isinstance(address, ipaddress.IPv6Address) and address.scope_id and not valid_ipv6_zone(address.scope_id):
        raise ValueError("monitor IPv6 zone must be a valid interface name")
    return cleaned


class LinkMonitorSummary(BaseModel):
    """链路监测统计摘要响应。"""

    monitor_id: int
    target_host: str
    enabled: bool = True
    # 窗口内没有样本时为空。探测成功与是否能取得延迟是两个独立事实。
    last_success: bool | None = None
    last_latency_ms: float | None = None
    avg_latency_ms: float | None = None
    min_latency_ms: float | None = None
    max_latency_ms: float | None = None
    jitter_ms: float | None = None
    packet_loss: float
    stability_score: int
    status: str
    sample_count: int
    last_checked_at: datetime | None = None


MonitorTarget = Annotated[str, Field(min_length=1, max_length=255), AfterValidator(_monitor_target)]
MonitorName = Annotated[str, Field(max_length=80), AfterValidator(lambda value: _validate_display_text(value, "monitor name"))]
MonitorInterval = Annotated[int, Field(ge=1, le=300)]
MonitorRetention = Annotated[int, Field(ge=1, le=90)]


class LinkMonitorCreate(BaseModel):
    """创建链路监测目标请求。"""

    target_host: MonitorTarget
    name: MonitorName | None = None
    interval_seconds: MonitorInterval = 10
    retention_days: MonitorRetention = 7
    enabled: bool = True


class LinkMonitorUpdate(BaseModel):
    """PATCH 仅覆盖明确提交的字段，避免单独停用监测时重置保留期。"""

    target_host: PatchField[MonitorTarget]
    name: MonitorName | None = None
    interval_seconds: PatchField[MonitorInterval]
    retention_days: PatchField[MonitorRetention]
    enabled: PatchField[bool]


class LinkMonitorRead(BaseModel):
    """链路监测目标响应。"""

    id: int
    node_id: int
    interface_id: int | None
    connection_endpoint_id: int | None = None
    name: str
    target_host: str
    interval_seconds: int
    retention_days: int
    enabled: bool
    next_due_at: datetime | None
    last_checked_at: datetime | None
    summary: LinkMonitorSummary | None = None

    model_config = {"from_attributes": True}


class LinkMonitorSampleRead(BaseModel):
    """单条链路监测样本响应。"""

    checked_at: datetime
    success: bool
    latency_ms: float | None = None
    error: str | None = None

    model_config = {"from_attributes": True}


class LinkMonitorSamplesResponse(BaseModel):
    """链路监测目标和样本列表响应。"""

    monitor: LinkMonitorRead
    summary: LinkMonitorSummary | None
    samples: list[LinkMonitorSampleRead]


class AgentLinkMonitorRead(BaseModel):
    """Agent 轮询到的单个链路监测目标。"""

    id: int
    target_host: str
    timeout_seconds: float


class AgentLinkMonitorPollResponse(BaseModel):
    """Agent 轮询链路监测目标响应。"""

    monitors: list[AgentLinkMonitorRead]


class AgentLinkMonitorResultItem(BaseModel):
    """Agent 上报的单个链路监测结果。"""

    monitor_id: PositiveId
    target_host: MonitorTarget | None = None
    checked_at: datetime | None = None
    success: bool
    latency_ms: float | None = None
    error: str | None = Field(default=None, max_length=500)

    @field_validator("checked_at")
    @classmethod
    def validate_checked_at(cls, value: datetime | None) -> datetime | None:
        """边界年份应用偏移量后可能越界。以字段错误拒收，避免到写事务中才失败。"""

        try:
            return normalize_database_datetime(value)
        except (OverflowError, ValueError) as exc:
            raise ValueError("checked_at is outside the UTC datetime range") from exc

    @field_validator("latency_ms")
    @classmethod
    def validate_latency(cls, value: float | None) -> float | None:
        """拒绝 NaN/无穷值和异常大的延迟，避免污染统计结果。"""

        if value is not None and (not math.isfinite(value) or value < 0 or value > 3_600_000):
            raise ValueError("latency_ms must be a finite value between 0 and 3600000")
        return value

    @field_validator("error")
    @classmethod
    def validate_error(cls, value: str | None) -> str | None:
        """拒绝错误信息中的控制字符，避免日志注入。"""

        return _validate_display_text(value, "monitor error")


class AgentLinkMonitorResultRequest(AgentCredentials):
    """Agent 批量上报链路监测结果请求。"""

    results: list[AgentLinkMonitorResultItem] = Field(max_length=100)
