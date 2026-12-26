"""节点注册、心跳、任务领取和执行结果。"""

from __future__ import annotations

import math
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

from .validation import (
    PositiveId,
    _read_object,
    _validate_display_text,
    redact_wireguard_response_secrets,
)


def _validate_metadata_json(value: Any, *, depth: int = 0, budget: list[int] | None = None) -> Any:
    """限制 Agent 平台元数据的深度、节点数和字符串大小。"""

    remaining = budget if budget is not None else [2048]
    remaining[0] -= 1
    if remaining[0] < 0 or depth > 8:
        raise ValueError("agent metadata is too deeply nested or too large")
    if isinstance(value, dict):
        if len(value) > 256:
            raise ValueError("agent metadata object has too many fields")
        for key, child in value.items():
            if not isinstance(key, str) or len(key) > 128 or any(ord(char) < 0x20 or ord(char) == 0x7F for char in key):
                raise ValueError("agent metadata field name is invalid")
            _validate_metadata_json(child, depth=depth + 1, budget=remaining)
    elif isinstance(value, list):
        if len(value) > 256:
            raise ValueError("agent metadata array has too many items")
        for child in value:
            _validate_metadata_json(child, depth=depth + 1, budget=remaining)
    elif isinstance(value, str):
        if len(value.encode("utf-8")) > 8192 or any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
            raise ValueError("agent metadata string is invalid or too large")
    elif isinstance(value, int) and not isinstance(value, bool):
        if len(str(abs(value))) > 128:
            raise ValueError("agent metadata integer is too large")
    elif value is None or isinstance(value, (bool, float)):
        if isinstance(value, float) and not math.isfinite(value):
            raise ValueError("agent metadata contains a non-finite number")
    else:
        raise ValueError("agent metadata contains an unsupported value")
    return value


def _validate_capabilities(values: list[str]) -> list[str]:
    """限制 Agent 能力标识的长度并清除首尾空白。"""

    normalized: list[str] = []
    for value in values:
        cleaned = value.strip()
        if not cleaned or len(cleaned) > 128 or any(ord(char) < 0x21 or ord(char) == 0x7F for char in cleaned):
            raise ValueError("agent capability is invalid")
        normalized.append(cleaned)
    return sorted(set(normalized))


class TaskRequestResult(BaseModel):
    """创建或复用任务后的统一响应。"""

    task_id: int | None
    status: str
    message: str
    result: dict[str, Any] | None = None

    @field_validator("result", mode="before")
    @classmethod
    def redact_result_secrets(cls, value: Any) -> Any:
        """隐藏复用任务响应里可能回显的 WireGuard 密钥。"""

        normalized = _read_object(value) if value is not None else None
        return redact_wireguard_response_secrets(normalized)


class AgentTaskStatusRead(BaseModel):
    """Agent 任务状态响应。"""

    id: int
    node_id: int
    type: str
    status: str
    result: dict[str, Any] | None

    model_config = {"from_attributes": True}

    @field_validator("result", mode="before")
    @classmethod
    def redact_result_secrets(cls, value: Any) -> Any:
        """隐藏任务状态响应中的 WireGuard 密钥，同时保留业务输出结构。"""

        normalized = _read_object(value) if value is not None else None
        return redact_wireguard_response_secrets(normalized)


class AgentCredentials(BaseModel):
    """所有 Agent RPC 共享的节点身份。"""

    node_id: PositiveId
    token: str = Field(min_length=1, max_length=1024, repr=False)


class AgentMetadata(AgentCredentials):
    """Agent 的版本与能力快照。字段省略和显式空快照的语义不同。"""

    agent_version: str | None = Field(default=None, max_length=32)
    protocol_version: int | None = Field(default=None, strict=True, ge=0, le=2**31 - 1)
    capabilities: list[str] = Field(default_factory=list, max_length=128)
    platform: dict[str, Any] = Field(default_factory=dict, max_length=256)

    @field_validator("agent_version")
    @classmethod
    def validate_metadata_text(cls, value: str | None) -> str | None:
        return _validate_display_text(value, "agent metadata")

    @field_validator("capabilities")
    @classmethod
    def validate_capability_values(cls, value: list[str]) -> list[str]:
        return _validate_capabilities(value)

    @field_validator("platform")
    @classmethod
    def validate_platform_values(cls, value: dict[str, Any]) -> dict[str, Any]:
        return _validate_metadata_json(value)


class AgentRegisterRequest(AgentMetadata):
    """Agent 注册请求。"""

    hostname: str | None = Field(default=None, max_length=255)
    management_ip: str | None = Field(default=None, max_length=64)
    public_ip: str | None = Field(default=None, max_length=64)

    @field_validator("hostname", "management_ip", "public_ip")
    @classmethod
    def validate_registration_text(cls, value: str | None) -> str | None:
        return _validate_display_text(value, "agent metadata")


class AgentHeartbeatRequest(AgentMetadata):
    """Agent 心跳请求。"""


class AgentPollRequest(AgentMetadata):
    """Agent 轮询任务请求。"""


class AgentTaskRead(BaseModel):
    """Agent 可执行任务响应。"""

    id: int
    type: str
    payload: dict[str, Any]


class AgentPollResponse(BaseModel):
    """Agent 轮询任务响应。"""

    tasks: list[AgentTaskRead]


class AgentTaskResultRequest(AgentCredentials):
    """Agent 上报任务结果请求。"""

    status: Literal["succeeded", "failed", "cancelled"]
    result: dict[str, Any] = Field(default_factory=dict)
