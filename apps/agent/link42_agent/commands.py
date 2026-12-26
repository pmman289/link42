from __future__ import annotations

from dataclasses import dataclass
import math
import os
import selectors
import signal
import subprocess
import time
from typing import Any, Mapping

from link42_common.diagnostics import scrub_text_for_log


MAX_COMMAND_OUTPUT_BYTES = 256 * 1024


def subprocess_env(overrides: Mapping[str, str] | None = None) -> dict[str, str]:
    """保留系统工具使用的环境，移除节点凭据和 PyInstaller 私有库路径。"""

    effective = os.environ.copy()
    original_path = effective.pop("LD_LIBRARY_PATH_ORIG", None)
    if "/_MEI" in effective.get("LD_LIBRARY_PATH", ""):
        if original_path:
            effective["LD_LIBRARY_PATH"] = original_path
        else:
            effective.pop("LD_LIBRARY_PATH", None)
    if overrides:
        effective.update(overrides)
    for name in (
        "LINK42_AGENT_TOKEN", "LINK42_MASTER_KEY", "LINK42_MASTER_KEY_FILE",
        "LINK42_ADMIN_PASSWORD", "LINK42_DATABASE_URL",
    ):
        effective.pop(name, None)
    return effective


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: str
    stderr: str
    truncated: bool = False


def interface_is_absent(result: dict[str, Any]) -> bool:
    """设备不存在可按幂等成功处理，权限不足、超时等错误不能等同于停止。"""

    if result.get("returncode") not in (1, 2):
        return False
    detail = str(result.get("stderr") or result.get("stdout") or "").lower()
    return (
        "no such device" in detail
        or "cannot find device" in detail
        or ("device " in detail and "does not exist" in detail)
        or ("interface " in detail and "not found" in detail)
        or detail.strip().rstrip(".") == "command failed: not found"
    )


def service_unit_is_absent(result: dict[str, Any]) -> bool:
    """只接受服务管理器明确指出目标单元不存在的响应。"""

    detail = str(result.get("stderr") or result.get("stdout") or "").lower()
    return result.get("returncode") in (1, 4, 5) and "unit " in detail and (
        "does not exist" in detail or "not loaded" in detail or "not found" in detail
    )


def require_cleanup_success(result: dict[str, Any], *, service: bool = False) -> None:
    """删除本机文件前确认清理命令已完成，允许重复清理不存在的目标。"""

    if result.get("returncode") == 0:
        return
    detail = str(result.get("stderr") or result.get("stdout") or "")
    absent = service_unit_is_absent(result) if service else interface_is_absent(result)
    if absent:
        return
    raise RuntimeError(f"interface cleanup failed ({result.get('returncode')}): {scrub_text_for_log(detail)}")


def decode_output(data: bytes, limit: int) -> str:
    """Decode invalid output safely while keeping the UTF-8 result within its limit."""

    text = data.decode("utf-8", errors="replace")
    return text.encode("utf-8")[:limit].decode("utf-8", errors="ignore")


def run_bounded_command(
    command: list[str],
    *,
    timeout: float,
    output_limit: int = MAX_COMMAND_OUTPUT_BYTES,
    env: Mapping[str, str] | None = None,
) -> CommandResult:
    """Drain both pipes continuously, retaining bounded output and enforcing a deadline.

    The agent runs on POSIX nodes. A separate process group lets a timeout also
    terminate child commands that keep a pipe open after their parent exits.
    Output past the limit is discarded, so neither memory nor disk grows with it.
    """

    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("command timeout must be a finite positive number")
    limit = max(1, min(int(output_limit), MAX_COMMAND_OUTPUT_BYTES))
    deadline = time.monotonic() + timeout
    captured = {"stdout": bytearray(), "stderr": bytearray()}
    truncated = False
    process = subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env if env is not None else subprocess_env(),
        stdin=subprocess.DEVNULL,
        start_new_session=True,
    )

    def kill_group() -> None:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass

    try:
        with selectors.DefaultSelector() as selector:
            for name in captured:
                pipe = getattr(process, name)
                os.set_blocking(pipe.fileno(), False)
                selector.register(pipe, selectors.EVENT_READ, name)
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(command, timeout)
                for key, _ in selector.select(remaining):
                    chunk = os.read(key.fd, 65536)
                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue
                    output = captured[key.data]
                    available = limit - len(output)
                    output.extend(chunk[:available])
                    truncated = truncated or len(chunk) > available
            process.wait(timeout=max(0, deadline - time.monotonic()))
    except subprocess.TimeoutExpired:
        kill_group()
        process.wait()
        raise subprocess.TimeoutExpired(
            command, timeout,
            output=decode_output(bytes(captured["stdout"]), limit),
            stderr=decode_output(bytes(captured["stderr"]), limit),
        ) from None
    except BaseException:
        kill_group()
        process.wait()
        raise
    finally:
        for stream in (process.stdout, process.stderr):
            if stream is not None:
                stream.close()
    return CommandResult(
        process.returncode,
        decode_output(bytes(captured["stdout"]), limit),
        decode_output(bytes(captured["stderr"]), limit),
        truncated,
    )
