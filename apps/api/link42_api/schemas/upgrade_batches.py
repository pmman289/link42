"""批量升级的请求、公开状态和主控内部快照。"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .validation import PositiveId

MAX_NODES = 200
MAX_PARALLEL = 10

Eligibility = Literal["ready", "manual", "current", "offline", "busy", "unavailable"]
BatchStatus = Literal["running", "paused", "stopping", "stopped", "completed", "failed"]
MemberStatus = Literal["waiting", "queued", "running", "confirming", "succeeded", "failed", "cancelled"]


class UpgradeChoice(BaseModel):
    model_config = ConfigDict(extra="forbid")
    node_id: PositiveId
    revision: str = Field(pattern=r"^[0-9a-f]{64}$")


class UpgradeSelection(BaseModel):
    model_config = ConfigDict(extra="forbid")
    target_version: str = Field(min_length=1, max_length=32)
    nodes: list[UpgradeChoice] = Field(min_length=1, max_length=MAX_NODES)

    @field_validator("nodes")
    @classmethod
    def unique_nodes(cls, nodes: list[UpgradeChoice]) -> list[UpgradeChoice]:
        if len({node.node_id for node in nodes}) != len(nodes):
            raise ValueError("重复的升级节点")
        return nodes


class UpgradeBatchStart(UpgradeSelection):
    request_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    batch_size: int = Field(default=1, strict=True, ge=1, le=MAX_PARALLEL)


class UpgradeMigration(BaseModel):
    filename: str
    content: str
    inventory: str


class UpgradeBatchAction(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: Literal["pause", "resume", "stop"]
    revision: str = Field(pattern=r"^[0-9a-f]{32}$")


class UpgradeCandidate(UpgradeChoice):
    name: str
    region: str | None
    current_version: str | None
    service: str
    mode: Eligibility
    reason: str
    online: bool


class UpgradeBatchSummary(BaseModel):
    id: int
    status: BatchStatus
    target_version: str
    batch_size: int
    created_at: datetime
    count: int


class UpgradeOverview(BaseModel):
    target_version: str
    nodes: list[UpgradeCandidate]
    recent: list[UpgradeBatchSummary]
    issue: str = ""
    max_nodes: int = MAX_NODES
    max_parallel: int = MAX_PARALLEL


class UpgradeMember(BaseModel):
    node_id: int
    name: str
    current_version: str | None
    status: MemberStatus = "waiting"
    task_id: int | None = None
    reason: str = ""


class PlannedMember(UpgradeMember):
    # 仅主控内部持有，当节点身份、安装平台或发布资源变化时停止投递。
    revision: str
    identity: str
    upgrade_id: str | None = None


class UpgradeBatchRead(UpgradeBatchSummary):
    revision: str
    pause_reason: str
    members: list[UpgradeMember]
