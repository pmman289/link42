"""Linux WireGuard 改名期间保留源文件和启动状态，确认新配置后再释放旧名。"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

from link42_common.diagnostics import scrub_text_for_log

from .commands import interface_is_absent, require_cleanup_success
from .service_manager import DirectWgQuickManager, OpenRCServiceManager, ServiceManager, SystemdServiceManager
from .validation import read_existing_bytes


def _running(direct: DirectWgQuickManager, name: str) -> bool:
    result = direct.run_command(["wg", "show", name], True)
    if result["returncode"] == 0:
        return True
    if interface_is_absent(result):
        return False
    raise RuntimeError(f"cannot determine WireGuard interface state: {name}")


@dataclass
class Rename:
    old_name: str
    path: Path
    manager: ServiceManager
    direct: DirectWgQuickManager
    state: dict[str, Any]
    original: bytes | None
    attempted_disable: bool = False

    def commit(self, new_name: str) -> dict[str, Any]:
        """新接口确实在内核中，且旧配置没有被其他进程替换，才允许删除旧文件。"""

        if not _running(self.direct, new_name):
            raise RuntimeError(f"renamed WireGuard interface did not start: {new_name}")
        if self.state.get("enabled_state") in {"enabled", "enabled-runtime"}:
            self.attempted_disable = True
            if isinstance(self.manager, SystemdServiceManager):
                flags = ["--runtime"] if self.state["enabled_state"] == "enabled-runtime" else []
                self.manager.run_command(["systemctl", "disable", *flags, self.state["unit"]], False)
            elif isinstance(self.manager, OpenRCServiceManager):
                self.manager.run_command(["rc-update", "del", self.state["unit"], "default"], False)
        if self.original is not None:
            if read_existing_bytes(self.path) != self.original:
                raise RuntimeError("previous WireGuard config changed during deployment")
            self.path.unlink()
        return {
            "confirmed": True, "previous_interface_name": self.old_name,
            "delete_config": {"changed": self.original is not None},
        }

    def recover(self, backend: ServiceManager | None) -> None:
        if self.original is not None and read_existing_bytes(self.path) != self.original:
            raise RuntimeError("previous WireGuard config changed during deployment")
        errors: list[str] = []
        if self.attempted_disable:
            try:
                if self.state["enabled_state"] == "enabled-runtime" and isinstance(self.manager, SystemdServiceManager):
                    self.manager.run_command(["systemctl", "enable", "--runtime", self.state["unit"]], False)
                else:
                    self.manager.enable(self.old_name)
            except Exception as exc:
                errors.append(scrub_text_for_log(exc))
        if backend is not None:
            try:
                if not _running(self.direct, self.old_name):
                    backend.start(self.old_name)
                if not _running(self.direct, self.old_name):
                    raise RuntimeError("original WireGuard interface did not restart")
            except Exception as exc:
                errors.append(scrub_text_for_log(exc))
        if errors:
            raise RuntimeError("; ".join(errors))


@contextmanager
def preserve_rename_source(
    old_name: str, old_path: Path, new_name: str, new_path: Path, new_config: str,
    manager: ServiceManager, direct: DirectWgQuickManager, max_bytes: int,
) -> Iterator[Rename]:
    """停源接口后才可重用端口和地址。失败时只重启原本在运行的接口。"""

    state = manager.state(old_name)
    if isinstance(manager, SystemdServiceManager) and (
        state.get("active_state") not in {"active", "inactive", "failed"}
        or state.get("enabled_state") not in {"enabled", "enabled-runtime", "disabled"}
    ):
        raise RuntimeError("unknown previous WireGuard service state")
    if old_path.exists() and old_path.stat().st_size > max_bytes:
        raise ValueError("WireGuard config file is too large")
    before = read_existing_bytes(old_path) if old_path.exists() else None
    if new_path.exists():
        # 网络中断后相同任务可以重新确认，但不能覆盖另一个用户维护的配置。
        if before is not None or new_path.stat().st_size > max_bytes or read_existing_bytes(new_path) != new_config.encode():
            raise RuntimeError("WireGuard rename target already exists")
    elif _running(direct, new_name):
        raise RuntimeError("WireGuard rename target is already running")
    live = _running(direct, old_name)
    if before is None and (live or state.get("managed")):
        raise RuntimeError("missing previous WireGuard config")
    backend = manager if state.get("active_state") == "active" else direct if live else None
    operation = Rename(old_name, old_path, manager, direct, state, before)
    try:
        if backend is not None:
            require_cleanup_success(backend.stop(old_name))
            if _running(direct, old_name):
                raise RuntimeError(f"previous WireGuard interface did not stop: {old_name}")
        yield operation
    except Exception as failure:
        try:
            operation.recover(backend)
        except Exception as recovery:
            raise RuntimeError(
                f"{scrub_text_for_log(failure)}; WireGuard rename recovery failed: {scrub_text_for_log(recovery)}"
            ) from recovery
        raise
