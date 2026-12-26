"""协议 v1 的主控响应校验。校验阶段不运行命令，也不记录响应正文。"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
import ipaddress
import json
import math
import re
from typing import Any

from link42_common.agent_protocol import AGENT_MONITOR_BATCH_LIMIT, AGENT_TASK_BATCH_LIMIT, AGENT_TASK_PAYLOAD_LIMIT


TASK_POLL = "/api/agent/tasks/poll"
MONITOR_POLL = "/api/agent/link-monitors/poll"
POLL_LIMITS = {
    TASK_POLL: ("tasks", AGENT_TASK_BATCH_LIMIT),
    MONITOR_POLL: ("monitors", AGENT_MONITOR_BATCH_LIMIT),
}
ACKNOWLEDGEMENTS = {
    "/api/agent/register": "registered",
    "/api/agent/heartbeat": "ok",
    "/api/agent/link-monitors/result": "recorded",
}
_TASK_NAME = re.compile(r"[a-z0-9_]+(?:\.[a-z0-9_]+)*")


def _unique_fields(items: list[tuple[str, Any]]) -> dict[str, Any]:
    fields: dict[str, Any] = {}
    for key, value in items:
        if key in fields:
            raise ValueError("duplicate JSON field")
        fields[key] = value
    return fields


def _integer(text: str) -> int:
    if len(text) > 128:
        raise ValueError("integer too large")
    return int(text)


def _number(text: str) -> float:
    number = float(text)
    if not math.isfinite(number):
        raise ValueError("non-finite number")
    return number


def decode_response(path: str, body: str) -> dict[str, Any]:
    """仅确认成功响应。空 2xx、意外页面或缺失 ACK 时保留原始待上报结果。"""

    try:
        parsed = json.loads(
            body, object_pairs_hook=_unique_fields, parse_int=_integer, parse_float=_number, parse_constant=_number,
        )
    except (ValueError, OverflowError, RecursionError) as exc:
        raise ValueError("主控未返回有效 JSON") from exc
    if not isinstance(parsed, dict):
        raise ValueError("主控响应格式错误")
    if path in POLL_LIMITS:
        name, limit = POLL_LIMITS[path]
        rows = parsed.get(name)
        if not isinstance(rows, list) or len(rows) > limit:
            raise ValueError("主控轮询批次格式或数量错误")
    expected = ACKNOWLEDGEMENTS.get(path)
    if re.fullmatch(r"/api/agent/tasks/[0-9]+/result", path):
        expected = "recorded"
    if expected and parsed.get("status") != expected:
        raise ValueError("主控未确认请求结果")
    return parsed


def record_id(row: object) -> int | None:
    value = row.get("id") if isinstance(row, dict) else None
    return value if type(value) is int and 0 < value < 2**63 else None


@dataclass
class TaskBatch:
    """可执行与拒绝的领取记录分开保存，同一 ID 严格处理一次。"""

    accepted: list[dict[str, Any]] = field(default_factory=list, repr=False)
    rejected: dict[int, str] = field(default_factory=dict)
    missing_id: int = 0


def _task_issue(task: dict[str, Any]) -> str | None:
    task_type = task.get("type")
    if not isinstance(task_type, str) or len(task_type) > 128 or not _TASK_NAME.fullmatch(task_type):
        return "invalid task type"
    payload = task.get("payload", {})
    if not isinstance(payload, dict):
        return "agent task payload must be an object"
    try:
        encoded = json.dumps(payload, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()
    except (TypeError, ValueError, OverflowError, RecursionError):
        return "invalid task payload"
    if len(encoded) > AGENT_TASK_PAYLOAD_LIMIT:
        return "task payload exceeds size limit"
    return None


def prepare_tasks(rows: list[dict[str, Any]]) -> TaskBatch:
    """先检查整个批次。重复 ID 的内容存在歧义，一个副作用也不能执行。"""

    identifiers = Counter(record_id(row) for row in rows)
    batch = TaskBatch(missing_id=identifiers[None])
    for row in rows:
        task_id = record_id(row)
        if task_id is None:
            continue
        issue = "duplicate task ID in response" if identifiers[task_id] > 1 else _task_issue(row)
        if issue:
            batch.rejected[task_id] = issue
        else:
            batch.accepted.append(row)
    # 老主控可能把多个任务和自升级一起领取。先处理普通任务并等待其回报。
    batch.accepted.sort(key=lambda task: task["type"] == "agent.self_upgrade")
    return batch


def validate_monitor(row: dict[str, Any]) -> None:
    """监测目标只接受主控约定的 IP 和超时范围，避免错误参数进入系统命令。"""

    target = row.get("target_host")
    if not isinstance(target, str) or not target or len(target) > 255:
        raise ValueError("invalid monitor address")
    address = ipaddress.ip_address(target)
    zone = getattr(address, "scope_id", None)
    if zone is not None and (
        zone in {".", ".."} or zone.startswith("-") or not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", zone)
    ):
        raise ValueError("invalid IPv6 zone")
    timeout = row.get("timeout_seconds", 2)
    if type(timeout) not in (int, float) or not 1 <= timeout <= 3:
        raise ValueError("invalid monitor timeout")
