from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from link42_common.connection_types import TASK_REQUIREMENTS
from sqlalchemy.orm import Session

from .. import models
from ..node_runtime import parse_version


@dataclass(frozen=True)
class NodePluginAction:
    """主控暴露给前端、最终由 Agent 执行的节点插件动作。"""

    name: str
    task_type: str
    risk: str = "read"
    requires_confirm: bool = False


@dataclass(frozen=True)
class AgentTaskSpec:
    """节点插件动作生成的 Agent 任务描述。"""

    task_type: str
    payload: dict[str, Any]


@dataclass
class NodePluginContext:
    """传给主控侧节点插件的上下文。"""

    node: models.Node
    db: Session
    actor: str = "admin"


class NodePlugin:
    """主控侧节点插件基类。"""

    type: str
    display_name: str
    description: str
    min_agent_version: str
    capabilities: list[str]
    actions: dict[str, NodePluginAction]

    def describe(self) -> dict[str, Any]:
        """返回插件元数据和可执行 action 列表。"""

        # 目录、详情和下发使用同一门槛。插件必须支持本版本暴露的全部动作。
        versions = [self.min_agent_version]
        for action in self.actions.values():
            minimum = TASK_REQUIREMENTS.get(action.task_type, {}).get("min_agent_version")
            if isinstance(minimum, str):
                versions.append(minimum)
        return {
            "type": self.type,
            "display_name": self.display_name,
            "description": self.description,
            "min_agent_version": max(versions, key=parse_version),
            "capabilities": self.capabilities,
            "actions": [
                {
                    "name": action.name,
                    "task_type": action.task_type,
                    "risk": action.risk,
                    "requires_confirm": action.requires_confirm,
                }
                for action in self.actions.values()
            ],
        }

    def status_for_node(self, context: NodePluginContext) -> dict[str, Any]:
        """根据节点能力和版本判断插件在该节点上是否可用。"""

        capabilities = set(context.node.agent_capabilities or [])
        missing = [capability for capability in self.capabilities if capability not in capabilities]
        description = self.describe()
        version_supported = parse_version(context.node.agent_version) >= parse_version(description["min_agent_version"])
        return {
            **description,
            "available": not missing and version_supported,
            "missing_capabilities": missing,
            "agent_version": context.node.agent_version,
            "version_supported": version_supported,
            "node_status": context.node.status,
        }

    def validate_payload(self, action: str, payload: dict[str, Any], context: NodePluginContext) -> dict[str, Any]:
        """校验并清洗插件 action 的前端 payload。"""

        if action not in self.actions:
            raise ValueError("plugin action not found")
        return dict(payload)

    def build_task(self, action: str, payload: dict[str, Any], context: NodePluginContext) -> AgentTaskSpec:
        """把已校验 payload 转换为 Agent 可执行任务。"""

        action_spec = self.actions[action]
        return AgentTaskSpec(task_type=action_spec.task_type, payload=payload)
