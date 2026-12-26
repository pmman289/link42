"""节点插件的发现、动作参数和受理结果。"""

from __future__ import annotations

import math
from typing import Any

from pydantic import BaseModel, Field, field_validator


def _validate_plugin_payload(value: Any, *, depth: int = 0, budget: list[int] | None = None, bytes_budget: list[int] | None = None) -> Any:
    """限制节点插件任务 payload，避免大批量配置耗尽 API/Agent 内存。"""

    remaining = budget if budget is not None else [12000]
    remaining_bytes = bytes_budget if bytes_budget is not None else [3 * 1024 * 1024]
    remaining[0] -= 1
    if remaining[0] < 0 or depth > 8:
        raise ValueError("plugin payload is too deeply nested or too large")
    if isinstance(value, dict):
        if len(value) > 2000:
            raise ValueError("plugin payload object has too many fields")
        for key, child in value.items():
            if not isinstance(key, str) or len(key) > 128 or any(ord(char) < 0x20 or ord(char) == 0x7F for char in key):
                raise ValueError("plugin payload field name is invalid")
            _validate_plugin_payload(child, depth=depth + 1, budget=remaining, bytes_budget=remaining_bytes)
    elif isinstance(value, list):
        if len(value) > 256:
            raise ValueError("plugin payload array has too many items")
        for child in value:
            _validate_plugin_payload(child, depth=depth + 1, budget=remaining, bytes_budget=remaining_bytes)
    elif isinstance(value, str):
        encoded_size = len(value.encode("utf-8"))
        if encoded_size > 512 * 1024 or any(ord(char) == 0 or ord(char) == 0x7F for char in value):
            raise ValueError("plugin payload string is invalid or too large")
        remaining_bytes[0] -= encoded_size
        if remaining_bytes[0] < 0:
            raise ValueError("plugin payload is too large")
    elif isinstance(value, int) and not isinstance(value, bool):
        if len(str(abs(value))) > 128:
            raise ValueError("plugin payload integer is too large")
    elif isinstance(value, float) and not math.isfinite(value):
        raise ValueError("plugin payload contains a non-finite number")
    elif value is not None and not isinstance(value, (bool, int, float)):
        raise ValueError("plugin payload contains an unsupported value")
    return value


class NodePluginActionRead(BaseModel):
    """节点插件 action 元数据响应。"""

    name: str
    task_type: str
    risk: str = "read"
    requires_confirm: bool = False


class NodePluginRead(BaseModel):
    """节点插件元数据响应。"""

    type: str
    display_name: str
    description: str
    min_agent_version: str
    capabilities: list[str]
    actions: list[NodePluginActionRead]


class NodePluginStatusRead(NodePluginRead):
    """指定节点上的插件可用性响应。"""

    available: bool
    missing_capabilities: list[str] = Field(default_factory=list)
    agent_version: str | None = None
    version_supported: bool = False
    node_status: str


class NodePluginActionRequest(BaseModel):
    """触发节点插件 action 请求。"""

    payload: dict[str, Any] = Field(default_factory=dict)

    @field_validator("payload")
    @classmethod
    def validate_payload(cls, value: dict[str, Any]) -> dict[str, Any]:
        """在任务入队前限制插件 payload 的结构和总大小。"""

        _validate_plugin_payload(value)
        return value


class NodePluginActionResult(BaseModel):
    """触发节点插件 action 后返回的任务信息。"""

    task_id: int
    plugin_type: str
    action: str
    status: str
    message: str
