"""审计日志所需的任务字段。"""

from __future__ import annotations

from link42_common.diagnostics import summarize_task_payload

from . import models


def summarize_agent_task(task: models.AgentTask) -> dict[str, object]:
    """生成 AgentTask 的日志摘要。"""

    return {
        "id": task.id,
        "node_id": task.node_id,
        "type": task.type,
        "status": task.status,
        "payload": summarize_task_payload(task.payload),
    }
