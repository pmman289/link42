"""主控与 Agent 的日志字段白名单和异常文本处理。"""
from __future__ import annotations

import re
from typing import Any


_FIELD_VALUE = re.compile(
    r"""(?i)((?:private[_-]?key|pre[_-]?shared[_-]?key|password|token|secret)(?:_value)?["']?\s*[:=]\s*)"""
    r"""(?:"(?:\\.|[^"\\\r\n])*"?|'(?:\\.|[^'\\\r\n])*'?|[^\s,;}]+)"""
)
_AUTHORIZATION = re.compile(r"""(?i)(authorization["']?\s*[:=]\s*)[^\r\n,}]+""")
_GENERATED_TOKEN = re.compile(r"\b(?:l42agent|l42lg|l42web|u2r)_[a-zA-Z0-9._-]+")
_LOG_CONTROLS = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028-\u202e\u2066-\u2069\ud800-\udfff]+")
_TASK_FIELDS = (
    "node_id", "interface_id", "interface_name", "plugin", "mode", "instance", "depends_on_task_id",
    "range_start", "range_end", "ip", "asn", "target", "protocol_name", "count", "max_hops",
    "command_timeout_seconds", "output_limit_bytes",
)


def redact_diagnostics(value: object, limit: int) -> str:
    """先限制异常文本的处理规模，带引号的值即使被截断也要完整遮盖。"""

    text = str(value)[:limit]
    text = _AUTHORIZATION.sub(r"\1***", text)
    text = _FIELD_VALUE.sub(r"\1***", text)
    return _GENERATED_TOKEN.sub("***", text)[:limit]


def scrub_text_for_log(value: object, limit: int = 500) -> str:
    """单行输出日志，不允许换行或终端控制符影响相邻记录。"""

    return _LOG_CONTROLS.sub(" ", redact_diagnostics(value, limit))


def _safe_fields(value: dict[str, Any], keys: tuple[str, ...]) -> dict[str, object]:
    summary: dict[str, object] = {}
    for key in keys:
        field = value.get(key)
        if isinstance(field, str):
            summary[key] = scrub_text_for_log(field)
        elif isinstance(field, (bool, int, float)):
            summary[key] = field
    return summary


def summarize_task_payload(payload: object) -> dict[str, object]:
    """仅记录可识别任务的标量元数据，忽略正文、嵌套对象及异常旧数据。"""

    return _safe_fields(payload, _TASK_FIELDS) if isinstance(payload, dict) else {}


def summarize_task_result(result: object) -> dict[str, object]:
    """结果只保留有界的字段名、简短状态和诊断信息。"""

    if not isinstance(result, dict):
        return {}
    summary = _safe_fields(result, (
        "error", "message", "runtime_status", "changed", "applied", "valid", "restored", "reboot_required",
    ))
    summary["keys"] = sorted(scrub_text_for_log(key, 64) for key in result)[:32]
    return summary
