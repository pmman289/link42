"""WireGuard 和 GRE 共用的 OpenWrt network 读写保护。"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
import json
from pathlib import Path
import stat
import time
from typing import Any
from uuid import uuid4

from link42_common.agent_protocol import bounded_list_result
from link42_common.diagnostics import scrub_text_for_log

from .commands import interface_is_absent, require_cleanup_success
from .validation import atomic_write_bytes, read_existing_bytes


OPENWRT_NETWORK_CONFIG = Path("/etc/config/network")
OPENWRT_NETWORK_CONFIG_MAX_BYTES = 512 * 1024
CommandRunner = Callable[[list[str], bool], dict[str, Any]]


def command_summary(results: list[dict[str, Any]]) -> dict[str, Any]:
    """执行完所有命令后再限制诊断明细，预留业务字段与嵌套清理结果的空间。"""

    return bounded_list_result(
        "commands", results, flag="commands_truncated", max_items=128, max_bytes=64 * 1024,
        metadata={"command_count": len(results)},
    )


def _active(run: CommandRunner, name: str) -> bool | None:
    """ifstatus 对尚未建立的接口返回 1。损坏的状态或权限错误都不能当作已停止。"""

    result = run(["ifstatus", name], True)
    if not result.get("truncated"):
        if interface_is_absent(result):
            return False
        if result.get("returncode") == 0:
            try:
                status = json.loads(result.get("stdout") or "{}")
            except (TypeError, ValueError, RecursionError):
                status = None
            if isinstance(status, dict) and isinstance(status.get("up"), bool):
                return None if status.get("pending") is True else status["up"]
    raise RuntimeError(f"cannot determine OpenWrt interface state: {name}")


def _wait_for(run: CommandRunner, expected: dict[str, bool]) -> None:
    """netifd 的 up/down 命令可在接口就绪前返回，等待时间有上限。"""

    for attempt in range(21):
        remaining = [name for name, wanted in expected.items() if _active(run, name) is not wanted]
        if not remaining:
            return
        if attempt < 20:
            time.sleep(0.2)
    raise RuntimeError(f"OpenWrt interface state did not settle: {', '.join(remaining)}")


class NetworkTransition:
    """只记录本次操作的接口，顺序为隧道、地址别名。磁盘快照恢复完成后再恢复运行状态。"""

    def __init__(self, run: CommandRunner, uci: str, ifup: str, ifdown: str):
        self.run = run
        self.uci = uci
        self.ifup = ifup
        self.ifdown = ifdown
        self.before: dict[str, bool] = {}
        self.touched = False
        self.committed: tuple[bytes, int] | None = None

    def remember_commit(self, path: Path) -> None:
        """只允许用部署前快照回退本次提交，不能覆盖随后的人工提交。"""

        self.committed = _snapshot(path)
        if self.committed is None:
            raise RuntimeError("OpenWrt network config is missing after commit")

    def capture(self, names: list[str]) -> None:
        for name in names:
            active = _active(self.run, name)
            if active is None:
                raise RuntimeError(f"OpenWrt interface transition in progress: {name}")
            self.before[name] = active

    def verify(self, expected: dict[str, bool]) -> None:
        _wait_for(self.run, expected)

    def restore(self) -> None:
        if not self.touched:
            return
        # 若 UCI revert 也失败，reload 会意外套用缓冲区中尚未提交的改动。
        require_clean_network(self.run, self.uci)
        self.run(["ubus", "call", "network", "reload"], False)
        failed = []
        for name, active in self.before.items():
            if active:
                try:
                    self.run([self.ifup, name], False)
                except Exception:
                    failed.append(name)
        # reload 可能根据 auto 重新启用原本由用户临时停用的接口。
        for name, active in reversed(self.before.items()):
            if not active:
                try:
                    require_cleanup_success(self.run([self.ifdown, name], True))
                except Exception:
                    failed.append(name)
        self.verify(self.before)
        if failed:
            raise RuntimeError(f"failed to restore OpenWrt interfaces: {', '.join(failed)}")


def _snapshot(path: Path) -> tuple[bytes, int] | None:
    if path.is_symlink():
        raise ValueError("OpenWrt network config must not be a symbolic link")
    if not path.exists():
        return None
    metadata = path.stat()
    if metadata.st_size > OPENWRT_NETWORK_CONFIG_MAX_BYTES:
        raise ValueError("OpenWrt network config is too large")
    contents = read_existing_bytes(path)
    if len(contents) > OPENWRT_NETWORK_CONFIG_MAX_BYTES:
        raise ValueError("OpenWrt network config is too large")
    return contents, stat.S_IMODE(metadata.st_mode)


@contextmanager
def protect_network_file(path: Path, runtime: NetworkTransition | None = None) -> Iterator[None]:
    """UCI commit 或后续 ifup 失败时，revert 无法恢复磁盘上已经提交的内容。"""

    before = _snapshot(path)
    try:
        yield
    except Exception as failure:
        try:
            if before is not None:
                contents, mode = before
                current = _snapshot(path)
                if current != before:
                    if runtime and runtime.committed is not None and current != runtime.committed:
                        backup = path.with_name(f".{path.name}.link42-backup-{uuid4().hex}")
                        atomic_write_bytes(backup, contents, mode=0o600)
                        raise RuntimeError(
                            f"OpenWrt network changed after commit; previous config saved at {backup}; "
                            f"{scrub_text_for_log(failure)}"
                        ) from failure
                    atomic_write_bytes(path, contents, mode=mode)
        except (OSError, ValueError) as restore_error:
            raise RuntimeError(f"{scrub_text_for_log(failure)}; UCI config restore failed") from restore_error
        if runtime is not None:
            try:
                runtime.restore()
            except Exception as restore_error:
                raise RuntimeError(
                    f"{scrub_text_for_log(failure)}; OpenWrt runtime restore failed: {scrub_text_for_log(restore_error)}"
                ) from restore_error
        raise


def read_network(run: CommandRunner, uci: str) -> str:
    """不完整的清单不能用于删除或覆盖配置。禁止在错误消息里回显含密钥的输出。"""

    result = run([uci, "-q", "show", "network"], True)
    if result.get("returncode") != 0 or result.get("truncated") or not isinstance(result.get("stdout"), str):
        raise RuntimeError("cannot read complete OpenWrt network configuration")
    return result["stdout"]


def network_sections(output: str) -> dict[str, dict[str, str]]:
    """只解析归属和端口台账所需的非敏感字段，兼容命名和匿名 section。"""

    sections: dict[str, dict[str, str]] = {}
    for line in output.splitlines():
        key, equals, value = line.partition("=")
        if not equals or not key.startswith("network."):
            continue
        name, _, field = key.removeprefix("network.").partition(".")
        if name and field in (
            "", "proto", "link42_gre_name", "link42_managed", "link42_owner", "link42_receipt", "listen_port",
        ):
            if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
                value = value[1:-1]
            sections.setdefault(name, {})[field] = value
    return sections


def require_clean_network(run: CommandRunner, uci: str) -> None:
    pending = run([uci, "changes", "network"], True)
    if pending.get("returncode") != 0 or pending.get("truncated") or not isinstance(pending.get("stdout"), str):
        raise RuntimeError("cannot inspect pending OpenWrt network changes")
    if str(pending.get("stdout") or "").strip():
        raise RuntimeError("OpenWrt network has pending changes; commit or revert them first")


@contextmanager
def uci_changes(
    run: CommandRunner, uci: str, *, transition: NetworkTransition | None = None,
) -> Iterator[None]:
    """network 的 commit/revert 作用于整个配置包，不能混取用户尚未提交的更改。"""

    require_clean_network(run, uci)
    try:
        yield
    except Exception as failure:
        # 已提交的受保护操作没有待撤销的修改。此后出现的暂存项属于其他操作者。
        if transition is not None and transition.committed is not None:
            raise
        try:
            if run([uci, "revert", "network"], True).get("returncode") != 0:
                raise RuntimeError("UCI revert failed")
        except Exception as rollback_error:
            raise RuntimeError(f"{failure}; UCI revert failed") from rollback_error
        raise
