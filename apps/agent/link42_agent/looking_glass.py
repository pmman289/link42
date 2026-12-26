from __future__ import annotations

import math
import shutil
import subprocess
import time
from typing import Any

from link42_common.diagnostic_targets import (
    normalize_bgp_asn as normalized_bgp_asn,
    normalize_bird_protocol_name as normalized_protocol_name,
    normalize_looking_glass_target as normalized_target,
    normalize_route_address as normalized_ip,
)

from .commands import MAX_COMMAND_OUTPUT_BYTES, run_bounded_command


DEFAULT_BIRD_COMMAND_TIMEOUT_SECONDS = 8.0
DEFAULT_PING_COMMAND_TIMEOUT_SECONDS = 12.0
DEFAULT_TRACEROUTE_COMMAND_TIMEOUT_SECONDS = 20.0
DEFAULT_OUTPUT_LIMIT_BYTES = MAX_COMMAND_OUTPUT_BYTES


def positive_float(value: object, default: float) -> float:
    """读取正数配置项，非法或空值时返回默认值。"""

    if not isinstance(value, (int, float, str)):
        return default
    try:
        parsed = float(value)
    except (OverflowError, ValueError):
        return default
    return parsed if math.isfinite(parsed) and parsed > 0 else default


def positive_int(value: object, default: int) -> int:
    """读取正整数配置项，非法或空值时返回默认值。"""

    if not isinstance(value, (int, float, str)):
        return default
    try:
        parsed = int(value)
    except (OverflowError, ValueError):
        return default
    return parsed if parsed > 0 else default


def truncate_text(value: str, limit_bytes: int) -> tuple[str, bool]:
    """按 UTF-8 字节数截断命令输出，并返回是否发生截断。"""

    encoded = value.encode("utf-8", errors="replace")
    if len(encoded) <= limit_bytes:
        return value, False
    truncated = encoded[:limit_bytes].decode("utf-8", errors="ignore")
    return truncated, True


def coerce_text(value: object) -> str:
    """把 subprocess 返回的文本或字节输出统一转成字符串。"""

    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


def birdc_binary() -> str:
    """查找 birdc 可执行文件。"""

    path = shutil.which("birdc")
    if not path:
        raise RuntimeError("birdc was not found")
    return path


def required_binary(name: str) -> str:
    """查找必须存在的系统命令。"""

    path = shutil.which(name)
    if not path:
        raise RuntimeError(f"{name} was not found")
    return path


def bounded_int(value: object, default: int, minimum: int, maximum: int) -> int:
    """读取带上下限的整数参数，非法或空值时返回默认值。"""

    parsed = positive_int(value, default)
    return max(minimum, min(maximum, parsed))


def bounded_output_limit(value: object) -> int:
    """限制任务请求的输出上限，即使调用方传入异常大的值。"""

    return min(positive_int(value, DEFAULT_OUTPUT_LIMIT_BYTES), DEFAULT_OUTPUT_LIMIT_BYTES)


def run_fixed_command(command: list[str], timeout: float, output_limit: int, timeout_message: str) -> dict[str, Any]:
    """执行固定参数命令，统一裁剪输出并返回原始 stdout/stderr。"""

    started_at = time.monotonic()
    try:
        completed = run_bounded_command(command, timeout=timeout, output_limit=output_limit)
    except subprocess.TimeoutExpired as exc:
        stdout, _ = truncate_text(coerce_text(exc.stdout), output_limit)
        stderr, _ = truncate_text(coerce_text(exc.stderr), output_limit)
        return {
            "command": " ".join(command[1:]),
            "exit_code": None,
            "stdout": stdout,
            "stderr": stderr or f"command timed out after {timeout:g}s",
            "truncated": True,
            "duration_ms": int((time.monotonic() - started_at) * 1000),
            "error_code": "timeout",
            "error": timeout_message,
        }
    result = {
        "command": " ".join(command[1:]),
        "exit_code": completed.returncode,
        "stdout": completed.stdout,
        "stderr": completed.stderr,
        "truncated": completed.truncated,
        "duration_ms": int((time.monotonic() - started_at) * 1000),
    }
    if completed.returncode != 0:
        result["error_code"] = "command_failed"
        result["error"] = "命令执行失败"
    return result


def execute_bird_route_lookup(payload: dict[str, Any]) -> dict[str, Any]:
    """执行受限的 birdc show route for <ip> all 查询并返回原始输出。"""

    target_ip = normalized_ip(payload.get("ip"))
    timeout = positive_float(payload.get("command_timeout_seconds"), DEFAULT_BIRD_COMMAND_TIMEOUT_SECONDS)
    output_limit = bounded_output_limit(payload.get("output_limit_bytes"))
    command = [birdc_binary(), "show", "route", "for", target_ip, "all"]
    result = run_fixed_command(command, timeout, output_limit, f"BIRD 查询超过 {timeout:g} 秒未返回")
    result["command"] = f"birdc show route for {target_ip} all"
    if result.get("error_code") == "command_failed":
        result["error"] = "BIRD 查询执行失败"
    return result


def execute_bird_routes_by_origin_as(payload: dict[str, Any]) -> dict[str, Any]:
    """执行受限的 birdc show route where bgp_path.last = <asn> all primary 查询并返回原始输出。"""

    asn = normalized_bgp_asn(payload.get("asn"))
    timeout = positive_float(payload.get("command_timeout_seconds"), DEFAULT_BIRD_COMMAND_TIMEOUT_SECONDS)
    output_limit = bounded_output_limit(payload.get("output_limit_bytes"))
    command = [
        birdc_binary(),
        "show",
        "route",
        "where",
        "bgp_path.last",
        "=",
        str(asn),
        "all",
        "primary",
    ]
    result = run_fixed_command(command, timeout, output_limit, f"BIRD ASN 路由查询超过 {timeout:g} 秒未返回")
    result["command"] = f"birdc show route where bgp_path.last = {asn} all primary"
    if result.get("error_code") == "command_failed":
        result["error"] = "BIRD ASN 路由查询执行失败"
    return result


def execute_bird_protocols(payload: dict[str, Any]) -> dict[str, Any]:
    """执行受限的 birdc show protocols 查询并返回原始输出。"""

    timeout = positive_float(payload.get("command_timeout_seconds"), DEFAULT_BIRD_COMMAND_TIMEOUT_SECONDS)
    output_limit = bounded_output_limit(payload.get("output_limit_bytes"))
    command = [birdc_binary(), "show", "protocols"]
    result = run_fixed_command(command, timeout, output_limit, f"BIRD 协议状态查询超过 {timeout:g} 秒未返回")
    result["command"] = "birdc show protocols"
    if result.get("error_code") == "command_failed":
        result["error"] = "BIRD 协议状态查询执行失败"
    return result


def execute_bird_protocol_detail(payload: dict[str, Any]) -> dict[str, Any]:
    """执行受限的 birdc show protocols all <protocol_name> 查询并返回原始输出。"""

    protocol_name = normalized_protocol_name(payload.get("protocol_name"))
    timeout = positive_float(payload.get("command_timeout_seconds"), DEFAULT_BIRD_COMMAND_TIMEOUT_SECONDS)
    output_limit = bounded_output_limit(payload.get("output_limit_bytes"))
    command = [birdc_binary(), "show", "protocols", "all", protocol_name]
    result = run_fixed_command(command, timeout, output_limit, f"BIRD 协议详情查询超过 {timeout:g} 秒未返回")
    result["command"] = f"birdc show protocols all {protocol_name}"
    if result.get("error_code") == "command_failed":
        result["error"] = "BIRD 协议详情查询执行失败"
    return result


def execute_ping(payload: dict[str, Any]) -> dict[str, Any]:
    """执行受限 ping 查询并返回原始输出。"""

    target = normalized_target(payload.get("target"))
    count = bounded_int(payload.get("count"), 4, 1, 10)
    per_probe_timeout = bounded_int(payload.get("per_probe_timeout_seconds"), 2, 1, 10)
    timeout = positive_float(payload.get("command_timeout_seconds"), DEFAULT_PING_COMMAND_TIMEOUT_SECONDS)
    output_limit = bounded_output_limit(payload.get("output_limit_bytes"))
    command = [required_binary("ping"), "-c", str(count), "-W", str(per_probe_timeout), target]
    result = run_fixed_command(command, timeout, output_limit, f"ping 超过 {timeout:g} 秒未返回")
    result["command"] = f"ping -c {count} -W {per_probe_timeout} {target}"
    if result.get("error_code") == "command_failed":
        result["error"] = "ping 执行失败"
    return result


def execute_traceroute(payload: dict[str, Any]) -> dict[str, Any]:
    """执行受限 traceroute 查询并返回原始输出。"""

    target = normalized_target(payload.get("target"))
    max_hops = bounded_int(payload.get("max_hops"), 30, 1, 64)
    wait_seconds = bounded_int(payload.get("wait_seconds"), 3, 1, 10)
    queries = bounded_int(payload.get("queries"), 3, 1, 5)
    timeout = positive_float(payload.get("command_timeout_seconds"), DEFAULT_TRACEROUTE_COMMAND_TIMEOUT_SECONDS)
    output_limit = bounded_output_limit(payload.get("output_limit_bytes"))
    command = [required_binary("traceroute"), "-n", "-m", str(max_hops), "-w", str(wait_seconds), "-q", str(queries), target]
    result = run_fixed_command(command, timeout, output_limit, f"traceroute 超过 {timeout:g} 秒未返回")
    result["command"] = f"traceroute -n -m {max_hops} -w {wait_seconds} -q {queries} {target}"
    if result.get("error_code") == "command_failed":
        result["error"] = "traceroute 执行失败"
    return result
