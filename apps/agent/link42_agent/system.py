from __future__ import annotations

from collections.abc import Iterator
from contextlib import nullcontext
from hashlib import sha256
from heapq import nsmallest
import logging
import math
import os
import platform
import re
import shutil
import socket
import subprocess
import time
from pathlib import Path
from typing import Any

from link42_common.agent_protocol import bounded_list_result
from link42_common.diagnostics import scrub_text_for_log
from link42_wireguard import parse_wg_quick, parsed_interface_to_dict

from .wireguard_rename import preserve_rename_source
from .service_manager import (
    DirectWgQuickManager,
    OpenRCServiceManager,
    OpenWrtUciManager,
    ServiceManager,
    SystemdServiceManager,
    UnsupportedServiceManager,
    detect_service_manager,
)
from .commands import MAX_COMMAND_OUTPUT_BYTES, interface_is_absent, require_cleanup_success, run_bounded_command, subprocess_env
from .validation import atomic_write_bytes, atomic_write_text, ensure_managed_directory, managed_child_path, read_existing_bytes, read_existing_text, reject_symlink_components, validate_interface_name


# wg-quick 默认配置目录；可通过环境变量覆盖，便于测试和非标准系统布局。
DEFAULT_WIREGUARD_DIR = "/etc/wireguard"
IMPORT_SCAN_MAX_CANDIDATES = 100
# Agent result uploads are capped at 1 MiB by the controller.  Leave headroom
# for JSON metadata when returning imported config contents.
IMPORT_SCAN_MAX_BYTES = 768 * 1024
WIREGUARD_CONFIG_MAX_BYTES = 512 * 1024
# Platform discovery runs several commands before each poll.  Keep a hung
# helper from occupying the whole offline window; individual long operations
# pass an explicit larger timeout where they need it.
DEFAULT_COMMAND_TIMEOUT_SECONDS = 5
OPENWRT_INTERFACE_STOP_TIMEOUT_SECONDS = 5.0
OPENWRT_INTERFACE_STOP_POLL_SECONDS = 0.2
logger = logging.getLogger("link42.agent.system")


def sanitize_command_for_log(command: list[str]) -> list[str]:
    """遮罩命令参数中的密钥和口令，避免日志或任务结果泄露敏感信息。"""

    sanitized: list[str] = []
    hide_next = False
    sensitive_flags = {"-k", "--key", "--password", "--token"}
    sensitive_fragments = ("private_key=", "preshared_key=", "password=", "token=")
    for item in command:
        text = str(item)
        lower_text = text.lower()
        if hide_next:
            sanitized.append("***")
            hide_next = False
            continue
        if lower_text in sensitive_flags:
            sanitized.append(text)
            hide_next = True
            continue
        if any(fragment in lower_text for fragment in sensitive_fragments):
            prefix, separator, _ = text.partition("=")
            sanitized.append(f"{prefix}{separator}***" if separator else "***")
            continue
        sanitized.append(text)
    return sanitized


def command_timeout_seconds() -> float:
    """读取系统命令超时时间，避免 systemctl 等命令卡死导致任务无限 running。"""

    value = os.getenv("LINK42_COMMAND_TIMEOUT", str(DEFAULT_COMMAND_TIMEOUT_SECONDS))
    try:
        timeout = float(value)
    except ValueError:
        return DEFAULT_COMMAND_TIMEOUT_SECONDS
    return timeout if math.isfinite(timeout) and timeout > 0 else DEFAULT_COMMAND_TIMEOUT_SECONDS


def get_hostname() -> str:
    """读取当前节点 hostname，用于 Agent 注册时上报。"""

    return socket.gethostname()


def get_service_manager_name() -> str:
    """返回当前主机使用的 wg-quick 服务管理后端名称。"""

    return detect_service_manager(run_command).name


def get_agent_platform() -> dict[str, Any]:
    """返回 Agent 当前运行平台信息，用于主控判断插件和升级资产。"""

    service_manager = get_service_manager_name()
    release = platform.release()
    os_release = read_os_release()
    libc_name, version = platform.libc_ver()
    libc_version: str | None = version or None
    if platform.system().lower() == "linux" and shutil.which("ldd"):
        result = run_command(["ldd", "--version"], allow_failure=True, log_failure=False)
        output = f"{result.get('stdout', '')}\n{result.get('stderr', '')}".lower()
        if "musl" in output:
            libc_name = "musl"
            libc_version = libc_version if libc_version and libc_version != "2.0" else None
    mimic_binary_present = bool(shutil.which("mimic"))
    mimic_health = mimic_runtime_health() if mimic_binary_present and service_manager == "systemd" else {"ready": False}
    return {
        "os": platform.system().lower(),
        "arch": platform.machine(),
        "service_manager": service_manager,
        "libc": libc_name or None,
        "libc_version": libc_version or None,
        "glibc": libc_version if libc_name == "glibc" else None,
        "kernel": release,
        "kernel_version": release,
        "kernel_major": parse_kernel_version(release)[0],
        "kernel_minor": parse_kernel_version(release)[1],
        "is_openwrt": service_manager == "openwrt-uci",
        "has_systemd": bool(shutil.which("systemctl")),
        "has_mimic": bool(mimic_health["ready"]),
        "mimic_binary_present": mimic_binary_present,
        "mimic_runtime_ready": bool(mimic_health["ready"]),
        "network_interfaces": network_interfaces(),
        "distro_id": os_release.get("ID"),
        "distro_version_id": os_release.get("VERSION_ID"),
        "distro_codename": os_release.get("VERSION_CODENAME") or os_release.get("UBUNTU_CODENAME"),
        "package_manager": "apt" if shutil.which("apt-get") else None,
    }


def mimic_runtime_ready() -> bool:
    """判断 mimic 是否真正处于可运行状态，而不是只存在半安装二进制。"""

    return bool(mimic_runtime_health()["ready"])


def mimic_runtime_health() -> dict[str, Any]:
    """检查 mimic 二进制、包状态、systemd unit、用户和内核模块是否齐备。"""

    checks: dict[str, Any] = {
        "binary": bool(shutil.which("mimic")),
        "packages": {},
        "systemd_unit": False,
        "user": False,
        "module": False,
        "dkms_status": None,
        "version": None,
    }
    if not checks["binary"]:
        return {"ready": False, "checks": checks}
    for package in ["mimic", "mimic-dkms"]:
        result = run_command(["dpkg-query", "-W", "-f=${db:Status-Abbrev}", package], True)
        status = str(result.get("stdout") or "").strip()
        checks["packages"][package] = status
    checks["systemd_unit"] = run_command(["systemctl", "cat", "mimic@.service"], True)["returncode"] == 0
    checks["user"] = run_command(["id", "-u", "mimic"], True)["returncode"] == 0
    checks["module"] = run_command(["modinfo", "mimic"], True)["returncode"] == 0
    dkms_result = run_command(["dkms", "status", "-m", "mimic"], True)
    checks["dkms_status"] = str(dkms_result.get("stdout") or dkms_result.get("stderr") or "").strip() or None
    version_result = run_command(["mimic", "--version"], True)
    checks["version"] = str(version_result.get("stdout") or version_result.get("stderr") or "").strip() or None
    packages_ready = all(status == "ii" for status in checks["packages"].values())
    ready = (
        bool(checks["binary"])
        and packages_ready
        and bool(checks["systemd_unit"])
        and bool(checks["user"])
        and bool(checks["module"])
        and version_result["returncode"] == 0
    )
    return {"ready": ready, "checks": checks}


def read_os_release(path: str = "/etc/os-release") -> dict[str, str]:
    """读取 /etc/os-release 中的发行版信息。"""

    target = Path(path)
    if not target.exists():
        return {}
    values: dict[str, str] = {}
    for line in target.read_text(encoding="utf-8", errors="ignore").splitlines():
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key] = value.strip().strip('"')
    return values


def parse_kernel_version(release: str) -> tuple[int, int, int]:
    """解析 Linux kernel release 的前三段数字。"""

    match = re.match(r"(\d+)\.(\d+)(?:\.(\d+))?", release)
    if not match:
        return (0, 0, 0)
    return (int(match.group(1)), int(match.group(2)), int(match.group(3) or 0))


def kernel_at_least(release: str, major: int, minor: int) -> bool:
    """判断内核版本是否达到指定 major/minor。"""

    current = parse_kernel_version(release)
    return current[:2] >= (major, minor)


def kernel_newer_than(release: str, major: int, minor: int) -> bool:
    """判断内核 major/minor 是否严格高于指定版本。"""

    current = parse_kernel_version(release)
    return current[:2] > (major, minor)


def network_interfaces() -> list[str]:
    """返回可用于中间层绑定的普通网络接口名。"""

    sys_class_net = Path("/sys/class/net")
    try:
        # 协议 v1 每个元数据列表最多 256 项。超限会让整台节点无法注册。
        return nsmallest(256, (
            item.name for item in sys_class_net.iterdir()
            if item.name != "lo" and not item.name.startswith(("wg", "tun", "tap"))
            and item.name.isprintable()
        ))
    except OSError:
        return []


def scan_wg_quick_configs(wireguard_dir: str = DEFAULT_WIREGUARD_DIR) -> list[dict[str, Any]]:
    """扫描并解析本机 wg-quick 配置文件。

    这里不会修改任何文件，只返回候选配置；是否导入、是否接管管理，都由
    前端和 API 后续流程决定。
    """

    return scan_wireguard_report(wireguard_dir)["candidates"]


def scan_wireguard_report(wireguard_dir: str) -> dict[str, Any]:
    """仅完整扫描允许主控移除已不存在的候选配置。"""

    return bounded_list_result(
        "candidates", _wireguard_candidates(wireguard_dir),
        max_items=IMPORT_SCAN_MAX_CANDIDATES, max_bytes=IMPORT_SCAN_MAX_BYTES,
    )


def _wireguard_candidates(wireguard_dir: str) -> Iterator[dict[str, Any] | None]:
    """逐条解析本机文件，未读取的文件标记为缺失，保留后续可用结果。"""

    if not shutil.which("wg-quick"):
        yield None
        return
    try:
        reject_symlink_components(Path(wireguard_dir))
        paths = sorted(path for path in Path(wireguard_dir).iterdir() if path.suffix == ".conf")
    except (OSError, ValueError):
        yield None
        return
    for path in paths:
        try:
            path = managed_child_path(wireguard_dir, path.name)
            content = read_existing_bytes(path, max_bytes=WIREGUARD_CONFIG_MAX_BYTES).decode("utf-8")
            parsed = parsed_interface_to_dict(parse_wg_quick(content, name=path.stem))
            yield {
                "path": str(path),
                "content": content,
                "parsed": parsed,
                "warnings": parsed.get("warnings", []),
            }
        except (OSError, ValueError):
            yield None


def _validate_wireguard_text(content: object) -> str:
    if not isinstance(content, str) or "\x00" in content:
        raise ValueError("WireGuard config must be text without NUL")
    if len(content.encode("utf-8")) > WIREGUARD_CONFIG_MAX_BYTES:
        raise ValueError("WireGuard config is too large")
    return content


def _verify_wireguard_file(
    payload: dict[str, Any], path: Path, *, deleting: bool = False,
) -> None:
    """按原始文件字节检查部署依据，不能通过不安全路径或使用扫描后的其他文件。"""

    if "expected_config_sha256" not in payload:
        return
    expected = payload["expected_config_sha256"]
    if not isinstance(expected, str) or not re.fullmatch(r"absent|[a-f0-9]{64}", expected):
        raise ValueError("invalid WireGuard configuration precondition")
    try:
        current = read_existing_bytes(path, max_bytes=WIREGUARD_CONFIG_MAX_BYTES)
    except FileNotFoundError:
        if expected == "absent" or deleting:
            return
    else:
        if sha256(current).hexdigest() == expected:
            return
    raise RuntimeError("WireGuard configuration changed on the node; refresh the configuration before retrying")


def publish_wireguard_config(target: Path, content: str) -> Path | None:
    """只负责文件发布。必须完成受限权限的备份以后才能替换现有配置。"""

    _validate_wireguard_text(content)
    ensure_managed_directory(target.parent)
    backup = rotate_wireguard_backup(target) if target.exists() else None
    atomic_write_text(target, content)
    return backup


def _restore_wireguard_config(
    interface_name: str,
    target: Path,
    proposed: str,
    backup: Path | None,
    manager: ServiceManager,
    service_state: dict[str, Any],
    *,
    originally_running: bool | None = None,
) -> None:
    """既有配置必须从备份恢复，找不到备份或发生并发修改时保留现场。"""

    if target.exists() and read_existing_bytes(target) != proposed.encode("utf-8"):
        raise RuntimeError("WireGuard config changed during deployment")
    if backup is None:
        stopped = manager.stop(interface_name)
        if isinstance(manager, DirectWgQuickManager):
            require_cleanup_success(stopped)
        target.unlink(missing_ok=True)
        return
    if originally_running is False:
        stopped = manager.stop(interface_name)
        if isinstance(manager, DirectWgQuickManager):
            require_cleanup_success(stopped)
        atomic_write_bytes(target, read_existing_bytes(backup))
        return
    atomic_write_bytes(target, read_existing_bytes(backup))
    if not isinstance(manager, DirectWgQuickManager) and service_state["active_state"] == "inactive":
        manager.stop(interface_name)
    else:
        # direct 模式缺乏服务状态；沿用重启旧配置的恢复语义。
        manager.restart(interface_name)


def _direct_wireguard_manager(manager: ServiceManager, wireguard_dir: str) -> DirectWgQuickManager:
    """复用当前后端的执行器，切换到 direct 时不能跳过注入的隔离边界。"""

    root = Path(wireguard_dir)
    directory = None if root == Path(DEFAULT_WIREGUARD_DIR) else root
    if isinstance(manager, DirectWgQuickManager) and manager.config_dir == directory:
        return manager
    if not isinstance(manager, (DirectWgQuickManager, SystemdServiceManager, OpenRCServiceManager)):
        raise RuntimeError("direct wg-quick is not available on this host")
    return DirectWgQuickManager(manager.run_command, directory)


def _require_service_config_dir(manager: ServiceManager, wireguard_dir: str) -> None:
    """按接口名安装的 wg-quick 服务只会读取系统默认目录。"""

    if manager.name in {"systemd", "openrc"} and Path(wireguard_dir) != Path(DEFAULT_WIREGUARD_DIR):
        raise RuntimeError(
            f"{manager.name} wg-quick services require {DEFAULT_WIREGUARD_DIR}; "
            "cannot use a custom WireGuard directory"
        )


def apply_wireguard_config(
    payload: dict[str, Any],
    wireguard_dir: str = DEFAULT_WIREGUARD_DIR,
    dry_run: bool = False,
) -> dict[str, Any]:
    """先校验配置和改名目标，再发布文件并应用。演练模式不操作服务或文件。"""

    interface_name = validate_interface_name(payload["interface_name"])
    config_text = _validate_wireguard_text(payload["config"])
    enable_on_boot = payload.get("enable_on_boot", False)
    if not isinstance(enable_on_boot, bool):
        raise ValueError("enable_on_boot must be a boolean")
    safe_rename = payload.get("rename_with_rollback", False)
    if not isinstance(safe_rename, bool):
        raise ValueError("rename_with_rollback must be a boolean")
    previous = payload.get("previous_interface_name")
    previous_name = validate_interface_name(previous, "previous interface name") if previous else None
    if safe_rename and (not previous_name or previous_name == interface_name):
        raise ValueError("WireGuard rename requires a different previous interface name")
    manager = detect_service_manager(run_command)
    if dry_run:
        parsed = parse_wg_quick(config_text, name=interface_name)
        uci = isinstance(manager, OpenWrtUciManager)
        return {
            "changed": False, "dry_run": True, "manager": manager.name,
            "config_backend": "uci" if uci else "wg-quick",
            "config_path": None if uci else str(wireguard_config_path(wireguard_dir, interface_name)),
            "warnings": parsed.warnings + [warning for peer in parsed.peers for warning in peer.warnings],
            "message": "dry-run enabled, configuration and network state were not changed",
        }
    if isinstance(manager, UnsupportedServiceManager):
        raise RuntimeError(manager.state(interface_name)["message"])
    if isinstance(manager, OpenWrtUciManager):
        if "expected_config_sha256" in payload:
            raise RuntimeError("WireGuard file checks require a wg-quick backend")
        if safe_rename:
            return manager.apply_config(
                interface_name, config_text, enable_on_boot=enable_on_boot, previous_name=previous_name,
            )
        result = manager.apply_config(interface_name, config_text, enable_on_boot=enable_on_boot)
    else:
        target = wireguard_config_path(wireguard_dir, interface_name)
        original_path = wireguard_config_path(wireguard_dir, previous_name) if safe_rename else target
        _verify_wireguard_file(payload, original_path)
        state = manager.state(interface_name)
        use_service = state["managed"] or enable_on_boot
        if use_service:
            _require_service_config_dir(manager, wireguard_dir)
        if previous_name and previous_name != interface_name and Path(wireguard_dir) != Path(DEFAULT_WIREGUARD_DIR):
            if manager.state(previous_name).get("managed"):
                _require_service_config_dir(manager, wireguard_dir)
        backend = (
            manager if use_service and not isinstance(manager, DirectWgQuickManager)
            else _direct_wireguard_manager(manager, wireguard_dir)
        )
        guarded = "expected_config_sha256" in payload
        originally_running = None
        if guarded and not safe_rename:
            kernel = run_command(["wg", "show", interface_name], allow_failure=True)
            originally_running = kernel["returncode"] == 0
            if not originally_running and not interface_is_absent(kernel):
                raise RuntimeError("cannot determine original WireGuard interface status")
            if payload["expected_config_sha256"] == "absent" and originally_running:
                raise RuntimeError("WireGuard interface already exists on the node")
        source = (
            preserve_rename_source(
                previous_name, wireguard_config_path(wireguard_dir, previous_name),
                interface_name, target, config_text, manager, _direct_wireguard_manager(manager, wireguard_dir),
                WIREGUARD_CONFIG_MAX_BYTES,
            )
            if safe_rename and previous_name else nullcontext(None)
        )
        with source as rename:
            _verify_wireguard_file(payload, original_path)
            if guarded and rename is not None and rename.original is not None:
                # 即使本端成功、远端失败，也给运维留下原配置的受限备份。
                atomic_write_bytes(rename.path.with_name(rename.path.name + ".link42-backup"), rename.original)
            backup = publish_wireguard_config(target, config_text)
            result = {
                "changed": True, "config_path": str(target), "backup_path": str(backup) if backup else None,
                "service": state,
            }
            if guarded:
                result["file_guard_verified"] = True
            enable_attempted = False
            try:
                restarted = backend.restart(interface_name)
                if use_service:
                    # 新配置可以启动后再启用自启，避免首次部署失败留下空服务。
                    result["restart"] = restarted
                    enable_attempted = enable_on_boot and not isinstance(backend, DirectWgQuickManager)
                    result["enable"] = backend.enable(interface_name) if enable_on_boot else None
                    if enable_on_boot and isinstance(backend, DirectWgQuickManager):
                        result["warnings"] = ["直接调用 wg-quick 的节点无法设置开机自启"]
                else:
                    result.update(restarted)
                if rename is not None:
                    result["rename_cleanup"] = rename.commit(interface_name)
                    return result
                if guarded and run_command(["wg", "show", interface_name], allow_failure=True)["returncode"] != 0:
                    raise RuntimeError("WireGuard interface did not start")
            except Exception as failure:
                try:
                    try:
                        _restore_wireguard_config(
                            interface_name, target, config_text, backup, backend, state,
                            originally_running=originally_running,
                        )
                    finally:
                        if enable_attempted and state.get("enabled_state") == "disabled":
                            disable_wireguard_service(
                                interface_name, manager, {**state, "managed": True, "enabled_state": "enabled"},
                            )
                except Exception as rollback:
                    raise RuntimeError(
                        f"{scrub_text_for_log(failure)}; WireGuard rollback incomplete: {scrub_text_for_log(rollback)}"
                    ) from rollback
                raise
    cleanup = cleanup_previous_wireguard_interface(previous_name, interface_name, manager, wireguard_dir)
    if cleanup or not isinstance(manager, OpenWrtUciManager):
        result["rename_cleanup"] = cleanup
    return result


def cleanup_previous_wireguard_interface(
    previous_interface_name: str | None,
    interface_name: str,
    manager: Any,
    wireguard_dir: str,
    dry_run: bool = False,
) -> dict[str, Any] | None:
    """清理改名后遗留的旧接口和旧配置文件。"""

    interface_name = validate_interface_name(interface_name)
    if not previous_interface_name:
        return None
    previous_interface_name = validate_interface_name(previous_interface_name, "previous interface name")
    if previous_interface_name == interface_name:
        return None
    target = wireguard_config_path(wireguard_dir, previous_interface_name)
    if dry_run:
        return {
            "changed": False,
            "dry_run": True,
            "previous_interface_name": previous_interface_name,
            "config_path": str(target),
            "message": "dry-run enabled, previous interface was not cleaned",
        }
    if isinstance(manager, OpenWrtUciManager):
        state = manager.state(previous_interface_name)
        if state["active_state"] == "active" and not state["managed"]:
            raise RuntimeError("cannot confirm OpenWrt WireGuard interface ownership")
        stop_result = manager.stop(previous_interface_name) if state["active_state"] == "active" else None
        openwrt_runtime = assert_wireguard_stopped(
            previous_interface_name, {"stop": stop_result}, wait_seconds=OPENWRT_INTERFACE_STOP_TIMEOUT_SECONDS
        )
        return {
            "previous_interface_name": previous_interface_name,
            "service": state,
            "stop": stop_result,
            "runtime": openwrt_runtime,
            "delete_config": manager.delete_config(previous_interface_name),
        }
    if isinstance(manager, UnsupportedServiceManager):
        return None

    state = manager.state(previous_interface_name)
    if state.get("managed"):
        _require_service_config_dir(manager, wireguard_dir)
    wg_state = run_command(["wg", "show", previous_interface_name], allow_failure=True)
    if wg_state["returncode"] != 0 and not interface_is_absent(wg_state):
        raise RuntimeError("cannot confirm previous WireGuard interface status")
    stop_result = None
    if state.get("active_state") == "active":
        stop_result = manager.stop(previous_interface_name)
    elif wg_state["returncode"] == 0:
        stop_result = _direct_wireguard_manager(manager, wireguard_dir).stop(previous_interface_name)
    runtime_after = assert_wireguard_stopped(previous_interface_name, {"stop": stop_result}) if stop_result else None

    disable_result = disable_wireguard_service(previous_interface_name, manager, state)
    deleted = False
    if target.exists():
        target.unlink()
        deleted = True
    return {
        "previous_interface_name": previous_interface_name,
        "config_path": str(target),
        "service": state,
        "wg": wg_state,
        "stop": stop_result,
        "runtime": runtime_after,
        "disable": disable_result,
        "delete_config": {"changed": deleted},
    }


def rotate_wireguard_backup(target: Path) -> Path:
    """先以仅属主可读写的权限替换备份，再清理同接口旧版的时间戳备份。"""

    backup = target.with_name(f"{target.name}.link42-backup")
    original = read_existing_bytes(target)
    if len(original) > WIREGUARD_CONFIG_MAX_BYTES:
        raise ValueError("WireGuard config file is too large")
    atomic_write_bytes(backup, original, mode=0o600)
    for old_backup in target.parent.glob(f"{target.name}.link42-backup-*"):
        old_backup.unlink(missing_ok=True)
    return backup


def wireguard_config_path(wireguard_dir: str, interface_name: object) -> Path:
    """生成受管目录内的 WireGuard 配置路径并拒绝符号链接穿越。"""

    name = validate_interface_name(interface_name)
    return managed_child_path(wireguard_dir, f"{name}.conf")


def read_wireguard_config(payload: dict[str, Any], wireguard_dir: str = DEFAULT_WIREGUARD_DIR) -> dict[str, Any]:
    """读取本机已写入的 WireGuard 配置，用于生成真实部署 diff。"""

    interface_name = validate_interface_name(payload["interface_name"])
    target = wireguard_config_path(wireguard_dir, interface_name)
    manager = detect_service_manager(run_command)
    if isinstance(manager, OpenWrtUciManager):
        return {
            "exists": False,
            "config": "",
            "config_backend": manager.name,
            "config_path": None,
            "service": manager.state(interface_name),
            "message": "OpenWrt UCI backend does not expose a wg-quick config file",
        }
    if not target.exists():
        return {"exists": False, "config": "", "config_path": str(target)}
    if target.stat().st_size > WIREGUARD_CONFIG_MAX_BYTES:
        raise ValueError("WireGuard config file is too large")
    return {"exists": True, "config": read_existing_text(target), "config_path": str(target)}


def get_wireguard_status(payload: dict[str, Any]) -> dict[str, Any]:
    """查询 WireGuard 接口当前是否存在于内核状态中。"""

    interface_name = validate_interface_name(payload["interface_name"])
    result = run_command(["wg", "show", interface_name], allow_failure=True)
    runtime_status = "running" if result["returncode"] == 0 else (
        "stopped" if interface_is_absent(result) else "unknown"
    )
    return {
        "runtime_status": runtime_status,
        "status": result,
        "service": get_wg_quick_service_state(interface_name),
    }


def assert_wireguard_stopped(
    interface_name: str,
    result: dict[str, Any] | None = None,
    *,
    wait_seconds: float = 0,
) -> dict[str, Any]:
    """确认接口已离开内核 WireGuard 状态，支持等待异步网络管理器完成。"""

    interface_name = validate_interface_name(interface_name)
    deadline = time.monotonic() + max(wait_seconds, 0)
    while True:
        current = get_wireguard_status({"interface_name": interface_name})
        if current["runtime_status"] == "stopped":
            return current
        if current["runtime_status"] == "unknown":
            raise RuntimeError(f"cannot confirm wireguard interface {interface_name} is stopped")
        if time.monotonic() >= deadline:
            detail = ""
            if result:
                failed_result = result.get("down") or result.get("stop") or result
                if isinstance(failed_result, dict):
                    detail = str(failed_result.get("stderr") or failed_result.get("stdout") or "").strip()
            suffix = f": {detail}" if detail else ""
            raise RuntimeError(f"wireguard interface {interface_name} is still running after stop{suffix}")
        time.sleep(OPENWRT_INTERFACE_STOP_POLL_SECONDS)


def disable_wireguard_service(interface_name: str, manager: Any, service_state: dict[str, Any]) -> dict[str, Any] | None:
    """删除配置文件前关闭 wg-quick 开机自启，避免重启后启动缺失配置。"""

    interface_name = validate_interface_name(interface_name)
    if isinstance(manager, OpenWrtUciManager) or isinstance(manager, UnsupportedServiceManager):
        return None
    if not service_state.get("managed"):
        return None
    if manager.name == "systemd":
        unit = str(service_state.get("unit") or f"wg-quick@{interface_name}.service")
        result = run_command(["systemctl", "disable", "--now", unit], allow_failure=True)
    elif manager.name == "openrc" and service_state.get("enabled_state") != "disabled":
        unit = str(service_state.get("unit") or f"wg-quick.{interface_name}")
        result = run_command(["rc-update", "del", unit, "default"], allow_failure=True)
    else:
        return None
    require_cleanup_success(result, service=True)
    return result


def start_wireguard_interface(
    payload: dict[str, Any], dry_run: bool = False, *, wireguard_dir: str | None = None,
) -> dict[str, Any]:
    """启动指定 WireGuard 接口。"""

    interface_name = validate_interface_name(payload["interface_name"])
    if dry_run:
        return {"changed": False, "dry_run": True, "message": "dry-run enabled, wg-quick up was not executed"}
    current = get_wireguard_status(payload)
    if current["runtime_status"] == "unknown":
        raise RuntimeError(f"cannot determine wireguard interface {interface_name} status")
    if current["runtime_status"] == "running":
        return {"changed": False, "runtime_status": "running", "message": "interface already running"}
    service_state = current["service"]
    manager = detect_service_manager(run_command)
    wireguard_dir = wireguard_dir or DEFAULT_WIREGUARD_DIR
    if isinstance(manager, OpenWrtUciManager) and not service_state["managed"]:
        raise RuntimeError("cannot confirm OpenWrt WireGuard interface ownership")
    if service_state["managed"]:
        _require_service_config_dir(manager, wireguard_dir)
        return {
            "changed": True,
            "service": service_state,
            "start": manager.start(interface_name),
        }
    return {"changed": True, "up": _direct_wireguard_manager(manager, wireguard_dir).start(interface_name)}


def stop_wireguard_interface(
    payload: dict[str, Any], dry_run: bool = False, *, wireguard_dir: str | None = None,
) -> dict[str, Any]:
    """关闭指定 WireGuard 接口。"""

    interface_name = validate_interface_name(payload["interface_name"])
    if dry_run:
        return {"changed": False, "dry_run": True, "message": "dry-run enabled, wg-quick down was not executed"}
    current = get_wireguard_status(payload)
    if current["runtime_status"] == "unknown":
        raise RuntimeError(f"cannot determine wireguard interface {interface_name} status")
    if current["runtime_status"] == "stopped":
        return {"changed": False, "runtime_status": "stopped", "message": "interface already stopped"}
    service_state = current["service"]
    manager = detect_service_manager(run_command)
    wireguard_dir = wireguard_dir or DEFAULT_WIREGUARD_DIR
    if isinstance(manager, OpenWrtUciManager) and not service_state["managed"]:
        raise RuntimeError("cannot confirm OpenWrt WireGuard interface ownership")
    if service_state["managed"]:
        _require_service_config_dir(manager, wireguard_dir)
        result = {
            "changed": True,
            "service": service_state,
            "stop": manager.stop(interface_name),
        }
        wait_seconds = OPENWRT_INTERFACE_STOP_TIMEOUT_SECONDS if isinstance(manager, OpenWrtUciManager) else 0
        result["runtime"] = assert_wireguard_stopped(interface_name, result, wait_seconds=wait_seconds)
        return result
    result = {"changed": True, "down": _direct_wireguard_manager(manager, wireguard_dir).stop(interface_name)}
    result["runtime"] = assert_wireguard_stopped(interface_name, result)
    return result


def delete_wireguard_config(
    payload: dict[str, Any],
    wireguard_dir: str = DEFAULT_WIREGUARD_DIR,
    dry_run: bool = False,
) -> dict[str, Any]:
    """删除指定 WireGuard 配置文件；调用方必须先确认接口已停止。"""

    interface_name = validate_interface_name(payload["interface_name"])
    target = wireguard_config_path(wireguard_dir, interface_name)
    manager = detect_service_manager(run_command)
    if dry_run:
        return {
            "changed": False,
            "dry_run": True,
            "config_path": str(target),
            "message": "dry-run enabled, config file was not deleted",
        }
    current = get_wireguard_status({"interface_name": interface_name})
    if current["runtime_status"] != "stopped":
        raise RuntimeError(f"wireguard interface {interface_name} must be stopped before deleting config")
    if isinstance(manager, OpenWrtUciManager):
        if "expected_config_sha256" in payload:
            raise RuntimeError("WireGuard file checks require a wg-quick backend")
        return manager.delete_config(interface_name)
    if isinstance(manager, UnsupportedServiceManager):
        raise RuntimeError(manager.state(interface_name)["message"])
    if current["service"].get("managed"):
        _require_service_config_dir(manager, wireguard_dir)
    _verify_wireguard_file(payload, target, deleting=True)
    service_disable = disable_wireguard_service(interface_name, manager, current["service"])
    verified = {"file_guard_verified": True} if "expected_config_sha256" in payload else {}
    if target.exists():
        _verify_wireguard_file(payload, target, deleting=True)
        target.unlink()
        return {"changed": True, "config_path": str(target), "service_disable": service_disable, **verified}
    return {
        **verified,
        "changed": bool(service_disable and service_disable.get("returncode") == 0),
        "config_path": str(target),
        "service_disable": service_disable,
        "message": "config file did not exist",
    }


def get_wg_quick_service_state(interface_name: str) -> dict[str, Any]:
    """识别接口是否已经由主机 init 系统管理。"""

    return detect_service_manager(run_command).state(interface_name)


def run_command(
    command: list[str],
    allow_failure: bool,
    *,
    timeout: float | None = None,
    env: dict[str, str] | None = None,
    log_failure: bool = True,
) -> dict[str, Any]:
    """执行系统命令，并按调用场景决定是否记录预期失败。"""

    effective_timeout = timeout if timeout is not None else command_timeout_seconds()
    effective_env = subprocess_env(env)
    safe_command = sanitize_command_for_log(command)
    contains_credentials = safe_command != command
    started_at = time.monotonic()
    logger.debug("执行系统命令 command=%s timeout=%s allow_failure=%s", safe_command, effective_timeout, allow_failure)
    try:
        bounded = run_bounded_command(
            command,
            timeout=effective_timeout,
            output_limit=MAX_COMMAND_OUTPUT_BYTES,
            env=effective_env,
        )
    except (FileNotFoundError, PermissionError) as exc:
        # 可选工具在探测后仍可能被卸载。此处不能把命令缺失解释成设备已停止。
        if not allow_failure:
            raise
        missing = isinstance(exc, FileNotFoundError)
        return {
            "command": safe_command,
            "returncode": 127 if missing else 126,
            "stdout": "",
            "stderr": "command not found" if missing else "permission denied",
            "truncated": False,
        }
    except subprocess.TimeoutExpired as exc:
        duration = time.monotonic() - started_at
        log_method = logger.warning if log_failure else logger.debug
        log_method("系统命令超时 command=%s timeout=%s duration=%.2fs", safe_command, effective_timeout, duration)
        result = {
            "command": safe_command,
            "returncode": 124,
            "stdout": "" if contains_credentials else str(exc.stdout or ""),
            "stderr": ("" if contains_credentials else str(exc.stderr or "")) or f"command timed out after {effective_timeout:g}s",
            "timeout": effective_timeout,
            "truncated": True,
        }
        if not allow_failure:
            raise RuntimeError(f"command timed out after {effective_timeout:g}s: {' '.join(safe_command)}") from exc
        return result
    duration = time.monotonic() - started_at
    # UCI 等工具可能把参数原样写入错误消息。含凭据的命令无需保留输出。
    stderr = "command output redacted" if contains_credentials and bounded.stderr else bounded.stderr
    result = {
        "command": safe_command,
        "returncode": bounded.returncode,
        "stdout": "" if contains_credentials else bounded.stdout,
        "stderr": stderr,
        "truncated": bounded.truncated,
    }
    if bounded.returncode == 0:
        logger.debug("系统命令完成 command=%s returncode=%s duration=%.2fs", safe_command, bounded.returncode, duration)
    else:
        log_method = logger.warning if log_failure else logger.debug
        log_method(
            "系统命令失败 command=%s returncode=%s duration=%.2fs stderr=%s",
            safe_command,
            bounded.returncode,
            duration,
            scrub_text_for_log(stderr),
        )
    if bounded.returncode != 0 and not allow_failure:
        raise RuntimeError(f"command failed: {' '.join(safe_command)}\n{scrub_text_for_log(stderr, limit=4096)}")
    return result
