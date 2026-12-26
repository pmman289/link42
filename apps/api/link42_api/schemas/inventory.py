"""端口台账的写入约束和只读视图。"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field, field_validator

from .validation import _validate_port


class PortInventorySettingRead(BaseModel):
    """端口台账范围设置响应。"""

    range_start: int | None = None
    range_end: int | None = None


class PortInventorySettingUpdate(BaseModel):
    """更新端口台账范围设置请求。"""

    range_start: int
    range_end: int

    @field_validator("range_start", "range_end")
    @classmethod
    def validate_range_port(cls, value: int) -> int:
        """校验范围端口号有效。"""

        return int(_validate_port(value) or value)


class PortInventoryEntryBase(BaseModel):
    """端口台账条目的公共字段。"""

    protocol: str = Field(pattern="^(?i:tcp|udp)$")
    port: int
    purpose: str = Field(default="", max_length=255)
    source: str = Field(default="manual", max_length=32)
    detected_process: str | None = Field(default=None, max_length=255)
    detected_pid: str | None = Field(default=None, max_length=64)
    detected_source: str | None = Field(default=None, max_length=255)

    @field_validator("protocol")
    @classmethod
    def normalize_protocol(cls, value: str) -> str:
        """协议统一转为大写，便于查重和展示。"""

        return value.upper()

    @field_validator("port")
    @classmethod
    def validate_inventory_port(cls, value: int) -> int:
        """校验台账端口号有效。"""

        return int(_validate_port(value) or value)


class PortInventoryEntryCreate(PortInventoryEntryBase):
    """创建端口台账条目请求。"""

    pass


class PortInventoryEntryUpdate(BaseModel):
    """更新端口台账条目请求。"""

    protocol: str | None = Field(default=None, pattern="^(?i:tcp|udp)$")
    port: int | None = None
    purpose: str | None = Field(default=None, max_length=255)
    source: str | None = Field(default=None, max_length=32)
    detected_process: str | None = Field(default=None, max_length=255)
    detected_pid: str | None = Field(default=None, max_length=64)
    detected_source: str | None = Field(default=None, max_length=255)

    @field_validator("protocol", "port", "purpose", "source", mode="before")
    @classmethod
    def reject_required_field_null(cls, value: Any) -> Any:
        """PATCH 可省略必填列，但不能将其清空为 NULL。"""

        if value is None:
            raise ValueError("field must not be null")
        return value

    @field_validator("protocol")
    @classmethod
    def normalize_optional_protocol(cls, value: str | None) -> str | None:
        """可选协议存在时统一转为大写。"""

        return value.upper() if value else value

    @field_validator("port")
    @classmethod
    def validate_optional_inventory_port(cls, value: int | None) -> int | None:
        """校验可选台账端口号有效。"""

        return _validate_port(value)


class PortInventoryEntryRead(PortInventoryEntryBase):
    """端口台账条目响应。"""

    id: int
    node_id: int
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class PortInventoryRead(BaseModel):
    """端口台账完整响应，包含范围设置和条目列表。"""

    setting: PortInventorySettingRead
    entries: list[PortInventoryEntryRead]
