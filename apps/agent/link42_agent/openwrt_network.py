"""WireGuard 和 GRE 共用的 OpenWrt network 读写保护。"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
import stat
from typing import Any

from .validation import atomic_write_bytes, read_existing_bytes


OPENWRT_NETWORK_CONFIG = Path("/etc/config/network")
OPENWRT_NETWORK_CONFIG_MAX_BYTES = 512 * 1024
CommandRunner = Callable[[list[str], bool], dict[str, Any]]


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
def protect_network_file(path: Path) -> Iterator[None]:
    """UCI commit 或后续 ifup 失败时，revert 无法恢复磁盘上已经提交的内容。"""

    before = _snapshot(path)
    try:
        yield
    except Exception as failure:
        try:
            if before is not None:
                contents, mode = before
                if path.is_symlink():
                    raise ValueError("network config became a symbolic link")
                if not path.exists() or read_existing_bytes(path) != contents or stat.S_IMODE(path.stat().st_mode) != mode:
                    atomic_write_bytes(path, contents, mode=mode)
        except (OSError, ValueError) as restore_error:
            raise RuntimeError(f"{failure}; UCI config restore failed") from restore_error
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
        if name and field in ("", "proto", "link42_gre_name", "listen_port"):
            if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
                value = value[1:-1]
            sections.setdefault(name, {})[field] = value
    return sections


@contextmanager
def uci_changes(run: CommandRunner, uci: str) -> Iterator[None]:
    """network 的 commit/revert 作用于整个配置包，不能混取用户尚未提交的更改。"""

    pending = run([uci, "changes", "network"], True)
    if pending.get("returncode") != 0 or pending.get("truncated"):
        raise RuntimeError("cannot inspect pending OpenWrt network changes")
    if str(pending.get("stdout") or "").strip():
        raise RuntimeError("OpenWrt network has pending changes; commit or revert them first")
    try:
        yield
    except Exception as failure:
        try:
            if run([uci, "revert", "network"], True).get("returncode") != 0:
                raise RuntimeError("UCI revert failed")
        except Exception as rollback_error:
            raise RuntimeError(f"{failure}; UCI revert failed") from rollback_error
        raise
