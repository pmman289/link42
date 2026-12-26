"""协议 v1 的批次、任务类别及上报大小约束。仅依赖 Python 标准库。"""
from __future__ import annotations

from collections.abc import Iterable
import json
import math
from typing import Any

from .connection_types import GRE_TASKS, WIREGUARD_TASKS


AGENT_BODY_LIMIT = 1024 * 1024
AGENT_RESULT_NODE_LIMIT = 10_000
AGENT_RESULT_LIST_LIMIT = 2000
AGENT_TASK_BATCH_LIMIT = 5
AGENT_MONITOR_BATCH_LIMIT = 10
AGENT_TASK_PAYLOAD_LIMIT = 2 * 1024 * 1024

# 演练不能确认部署成功，也不能放行依赖它的任务。BIRD 的完整校验会
# 临时替换节点配置，因此同样属于会写本机文件的操作。
AGENT_MUTATING_TASKS = frozenset({
    WIREGUARD_TASKS.apply_config, WIREGUARD_TASKS.start, WIREGUARD_TASKS.stop, WIREGUARD_TASKS.delete_config,
    GRE_TASKS.apply_config, GRE_TASKS.start, GRE_TASKS.stop, GRE_TASKS.delete_config,
    "node_plugin.bird.validate", "node_plugin.bird.apply", "node_plugin.bird.apply_many",
    "agent.self_upgrade", "middleware.install",
    *(f"middleware.{name}.{action}" for name in ("udp2raw", "mimic") for action in ("apply", "start", "stop", "delete")),
})


def validate_agent_result_json(value: Any, *, _depth: int = 0, _budget: list[int] | None = None) -> None:
    """限制 Agent 结果 JSON 的深度和节点数，避免异常结果耗尽解析/序列化资源。"""

    budget = _budget if _budget is not None else [AGENT_RESULT_NODE_LIMIT]
    budget[0] -= 1
    if budget[0] < 0 or _depth > 16:
        raise ValueError("agent task result is too deeply nested or too large")
    if isinstance(value, dict):
        if len(value) > 2000:
            raise ValueError("agent task result object has too many fields")
        for key, child in value.items():
            if (
                not isinstance(key, str)
                or len(key) > 256
                or any(ord(char) < 0x20 or ord(char) == 0x7F or 0xD800 <= ord(char) <= 0xDFFF for char in key)
            ):
                raise ValueError("agent task result field name is invalid")
            validate_agent_result_json(child, _depth=_depth + 1, _budget=budget)
        return
    if isinstance(value, list):
        if len(value) > AGENT_RESULT_LIST_LIMIT:
            raise ValueError("agent task result array has too many items")
        for child in value:
            validate_agent_result_json(child, _depth=_depth + 1, _budget=budget)
        return
    if isinstance(value, str):
        if len(value.encode("utf-8")) > AGENT_BODY_LIMIT:
            raise ValueError("agent task result string is too large")
        return
    if isinstance(value, int) and not isinstance(value, bool):
        if len(str(abs(value))) > 128:
            raise ValueError("agent task result integer is too large")
        return
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError("agent task result contains a non-finite number")
    if value is None or isinstance(value, (bool, int, float)):
        return
    raise ValueError("agent task result contains an unsupported value")


def _encoded_size(value: Any) -> int:
    """与 AgentClient 的紧凑 UTF-8 请求编码一致。"""

    return len(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


def bounded_list_result(
    field: str,
    rows: Iterable[dict[str, Any] | None],
    *,
    metadata: dict[str, Any] | None = None,
    flag: str = "partial",
    max_items: int = AGENT_RESULT_LIST_LIMIT,
    max_bytes: int = AGENT_BODY_LIMIT - 4096,
) -> dict[str, Any]:
    """逐行计算列表响应的结构和字节开销，为认证和状态留出余量。

    行为 None 表示读取失败。单行异常或过大时仍尝试后续行，避免一条记录
    使整个任务无法上报。根对象和空列表的开销仅计算一次。
    """

    items: list[dict[str, Any]] = []
    result = {**(metadata or {}), field: items, flag: False}
    budget = [AGENT_RESULT_NODE_LIMIT]
    validate_agent_result_json(result, _budget=budget)
    remaining = min(max_bytes, AGENT_BODY_LIMIT - 4096) - _encoded_size(result)
    limit = min(max_items, AGENT_RESULT_LIST_LIMIT)
    for row in rows:
        if len(items) >= limit or budget[0] <= 0 or remaining <= 0:
            result[flag] = True
            break
        if row is None:
            result[flag] = True
            continue
        available = budget.copy()
        try:
            validate_agent_result_json(row, _depth=2, _budget=available)
            size = _encoded_size(row) + int(bool(items))  # 行间逗号。
        except ValueError:
            result[flag] = True
            continue
        if size > remaining:
            result[flag] = True
            continue
        items.append(row)
        remaining -= size
        budget = available
    return result
