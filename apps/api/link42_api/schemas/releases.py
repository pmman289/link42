"""发布清单及节点升级计划。"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field, field_validator


class AgentReleaseAsset(BaseModel):
    """单个 Agent 发布资产描述。"""

    path: str = Field(min_length=1, max_length=512)
    sha256: str = Field(pattern=r"^[0-9a-fA-F]{64}$")
    size: int | None = Field(default=None, ge=0, le=512 * 1024 * 1024)
    install_mode: Literal["binary", "source"] = "binary"

    @field_validator("path")
    @classmethod
    def validate_path(cls, value: str) -> str:
        """发布资产只能是 release 根目录下的相对普通路径。"""

        cleaned = value.strip()
        if (
            not cleaned
            or "\\" in cleaned
            or cleaned.startswith("/")
            or cleaned.startswith("~")
            or any(part in {"", ".", ".."} for part in cleaned.split("/"))
            or any(ord(char) < 0x20 or ord(char) == 0x7F for char in cleaned)
        ):
            raise ValueError("agent release asset path must be a relative safe path")
        return cleaned


class AgentReleaseInfo(BaseModel):
    """单个 Agent 版本的发布信息。"""

    released_at: str | None = None
    protocol_version: int | None = Field(default=None, strict=True)
    notes: str | None = None
    assets: dict[str, AgentReleaseAsset] = Field(default_factory=dict)


class AgentReleaseManifest(BaseModel):
    """Agent 发布清单。"""

    latest: str | None = None
    minimum_supported: str | None = None
    releases: dict[str, AgentReleaseInfo] = Field(default_factory=dict)


class AgentUpgradePlan(BaseModel):
    """节点 Agent 升级计划响应。"""

    node_id: int
    current_version: str | None
    target_version: str | None
    upgrade_mode: str
    reason: str | None = None
    matched_platform: str | None = None
    matched_asset: AgentReleaseAsset | None = None
    manual_command: str | None = None
    status: str | None = None


class AgentUpgradeRequest(BaseModel):
    """触发 Agent 升级请求。"""

    target_version: str | None = None
    force: bool = False
