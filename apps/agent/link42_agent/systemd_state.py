"""只读采集可由 Link42 启停、自启的普通 systemd 实例，拒绝未知状态。"""
from __future__ import annotations

from collections.abc import Callable
from typing import Any

from .commands import service_unit_is_absent


def read_unit_state(
    run: Callable[[list[str], bool], dict[str, Any]], systemctl: str, unit: str,
) -> tuple[bool, str]:
    """区分未安装、手动停止和运行中。命令失败时不能按新服务处理。"""

    running = run([systemctl, "is-active", unit], True)
    enabled = run([systemctl, "is-enabled", unit], True)
    if running.get("truncated") or enabled.get("truncated"):
        raise RuntimeError(f"truncated service state: {unit}")

    state = str(running.get("stdout") or "").strip()
    code = running.get("returncode")
    if code == 0 and state in {"", "active"}:
        active = True
    elif (
        (code in (3, 4) and state in {"inactive", "failed", "unknown", "not-found"})
        or (code == 3 and not state and not running.get("stderr"))
        or service_unit_is_absent(running)
    ):
        active = False
    else:
        raise RuntimeError(f"cannot determine service state: {unit}")

    startup = str(enabled.get("stdout") or "").strip()
    code = enabled.get("returncode")
    if code == 0 and startup in {"", "enabled", "enabled-runtime"}:
        return active, startup or "enabled"
    if code == 1 and startup in {"", "disabled"} and not enabled.get("stderr"):
        return active, "disabled"
    detail = str(enabled.get("stderr") or "").lower()
    if not active and (
        (code in (1, 4) and startup == "not-found")
        or service_unit_is_absent(enabled)
        or (code in (1, 4) and unit.lower() in detail and "no such file or directory" in detail)
    ):
        return False, "disabled"
    raise RuntimeError(f"cannot determine service startup state: {unit}")
