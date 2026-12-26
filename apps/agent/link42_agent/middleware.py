from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import platform
import re
import secrets
import shlex
import shutil
import stat
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional
from urllib import request
from urllib.parse import urlsplit

from link42_common.connection_types import validate_udp2raw_password
from link42_common.diagnostics import scrub_text_for_log

from .commands import service_unit_is_absent
from .config import AgentConfig
from .controller_http import open_controller_asset
from .service_manager import OpenWrtUciManager, detect_service_manager
from .system import kernel_newer_than, mimic_runtime_health, read_os_release, run_command
from .systemd_state import read_unit_state
from .udp2raw_wrapper import procd_command, systemd_wrapper
from .validation import (
    atomic_write_bytes,
    atomic_write_text,
    ensure_managed_directory,
    managed_child_path,
    read_existing_bytes,
    read_existing_text,
    reject_symlink_components,
    validate_instance_name as validate_managed_instance_name,
    validate_interface_name,
)


UDP2RAW_BIN = Path(os.getenv("LINK42_UDP2RAW_BIN", "/usr/local/bin/udp2raw"))


def _configured_directory(key: str, default: str) -> Path:
    """由安装位置决定实例目录，禁止模糊的相对位置和根目录。"""

    directory = Path(os.environ.get(key, default))
    if not directory.is_absolute() or directory == directory.parent or ".." in directory.parts:
        raise ValueError(f"{key} must be an absolute directory below root")
    return directory


UDP2RAW_CONFIG_DIR = _configured_directory("LINK42_UDP2RAW_CONFIG_DIR", "/etc/link42/middleware/udp2raw")
UDP2RAW_LIBEXEC = Path(os.getenv("LINK42_UDP2RAW_LIBEXEC", "/usr/local/libexec/link42-udp2raw-systemd"))
UDP2RAW_SERVICE_PREFIX = os.getenv("LINK42_UDP2RAW_SERVICE_PREFIX", "link42-udp2raw")
UDP2RAW_SERVER_UNIT = Path(
    os.getenv("LINK42_UDP2RAW_SERVER_UNIT", f"/etc/systemd/system/{UDP2RAW_SERVICE_PREFIX}-server@.service")
)
UDP2RAW_CLIENT_UNIT = Path(
    os.getenv("LINK42_UDP2RAW_CLIENT_UNIT", f"/etc/systemd/system/{UDP2RAW_SERVICE_PREFIX}-client@.service")
)
OPENWRT_INIT_DIR = Path("/etc/init.d")
MIMIC_CONFIG_DIR = _configured_directory("LINK42_MIMIC_CONFIG_DIR", "/etc/link42/middleware/mimic")
MIMIC_SYSTEM_CONFIG_DIR = _configured_directory("LINK42_MIMIC_SYSTEM_CONFIG_DIR", "/etc/mimic")
MIMIC_BIN = Path("/usr/bin/mimic")
MIMIC_BLOCK_BEGIN = "# BEGIN Link42 managed mimic filters"
MIMIC_BLOCK_END = "# END Link42 managed mimic filters"
MIMIC_OFFICIAL_RELEASE_CODENAMES = {"bookworm", "noble", "trixie"}
MAX_MIMIC_METADATA_BYTES = 4 * 1024 * 1024
MAX_MIMIC_ASSET_BYTES = 512 * 1024 * 1024
MAX_UDP2RAW_ASSET_BYTES = 512 * 1024 * 1024
MAX_MANAGED_MIDDLEWARE_CONFIG_BYTES = 256 * 1024


def read_managed_middleware_text(path: Path) -> str:
    """读取受管中间层配置并限制单文件大小，避免本地文件耗尽 Agent 内存。"""

    return read_existing_bytes(path, max_bytes=MAX_MANAGED_MIDDLEWARE_CONFIG_BYTES).decode("utf-8")


def _file_revision(path: Path) -> tuple[int, ...] | None:
    """服务命令可能耗时较长，检测期间发生的替换、就地写入和权限变更。"""

    reject_symlink_components(path.parent)
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(metadata.st_mode):
        raise ValueError(f"managed middleware file must be a regular file: {path}")
    return metadata.st_dev, metadata.st_ino, metadata.st_size, metadata.st_mtime_ns, metadata.st_ctime_ns


@dataclass
class _ManagedFile:
    path: Path
    content: str | None = field(repr=False)
    mode: int
    expected: tuple[int, ...] | None

    @classmethod
    def capture(cls, path: Path) -> _ManagedFile:
        revision = _file_revision(path)
        if revision is None:
            return cls(path, None, 0, None)
        return cls(path, read_managed_middleware_text(path), stat.S_IMODE(path.lstat().st_mode), revision)

    def check_current(self) -> None:
        if _file_revision(self.path) != self.expected:
            raise RuntimeError(f"managed middleware file changed on node: {self.path}")

    def restore(self) -> None:
        if self.content is None:
            self.check_current()
            self.path.unlink(missing_ok=True)
            return
        try:
            self.check_current()
            atomic_write_text(self.path, self.content, mode=self.mode)
        except Exception as failure:
            # 文件本身可能被锁定或不可替换。尽量保住内存中最后一份旧配置。
            backup = self.path.with_name(f".link42-{secrets.token_hex(8)}.bak")
            try:
                atomic_write_bytes(backup, self.content.encode("utf-8"), mode=0o600)
            except Exception as exc:
                raise RuntimeError(f"{failure}. Could not preserve backup: {exc}") from failure
            raise RuntimeError(f"Backup retained at {backup}. {failure}") from failure


def _checked_service_command(command: list[str], allow_failure: bool = False) -> dict[str, Any]:
    result = run_command(command, allow_failure)
    if result.get("returncode") != 0:
        raise RuntimeError(command_failure_message({"command": command, **result}))
    return result if command[0] == "systemctl" else normalize_openwrt_result(result)


@dataclass
class _ServiceChange:
    """分别记录进程和自启状态。命令超时也可能已改变服务，调用前即登记。"""

    target: str | Path  # systemd unit 名或 OpenWrt init 文件
    active: bool
    startup: str
    runtime_attempted: bool = False
    startup_changed: bool = False
    files: list[_ManagedFile] = field(default_factory=list)

    @classmethod
    def capture(cls, target: str | Path) -> _ServiceChange:
        if isinstance(target, str):
            return cls(target, *read_unit_state(run_command, "systemctl", target))
        if not target.exists():
            return cls(target, False, "disabled")
        running = normalize_openwrt_result(run_command([str(target), "status"], True))
        enabled = normalize_openwrt_result(run_command([str(target), "enabled"], True))
        # 超时、权限错误和服务管理器不可达时，不能把未知状态当作已停止或未启用。
        if running.get("truncated") or running.get("returncode") not in (0, 3) or running.get("stderr"):
            raise RuntimeError(command_failure_message(running))
        if enabled.get("truncated") or enabled.get("returncode") not in (0, 1) or enabled.get("stderr"):
            raise RuntimeError(command_failure_message(enabled))
        startup = "enabled" if enabled["returncode"] == 0 else "disabled"
        return cls(target, running["returncode"] == 0, startup)

    def command(self, action: str) -> list[str]:
        if isinstance(self.target, Path):
            return [str(self.target), action]
        return ["systemctl", action, self.target]

    def record_write(self, snapshot: _ManagedFile) -> None:
        self.files.append(snapshot)
        snapshot.expected = _file_revision(snapshot.path)

    def run(self, command: list[str], allow_failure: bool = False) -> dict[str, Any]:
        action = command[1]
        if action in {"start", "stop", "restart"} or "--now" in command:
            self.runtime_attempted = True
        if action in {"enable", "disable"}:
            self.startup_changed = True
        result = _checked_service_command(command, allow_failure)
        if action in {"enable", "disable"}:
            self.startup_changed = self.startup != ("enabled" if action == "enable" else "disabled")
        return result

    def rollback(self) -> list[str]:
        errors: list[str] = []

        def recover(command: list[str]) -> None:
            try:
                _checked_service_command(command, allow_failure=True)
            except Exception as exc:
                errors.append(f"{' '.join(command)} ({scrub_text_for_log(exc)})")

        # 撤销本次新增的运行状态和自启链接，再移除首次部署生成的 procd 脚本。
        if self.runtime_attempted and not self.active:
            recover(self.command("stop"))
        if self.startup_changed and self.startup != "enabled":
            recover(self.command("disable"))
        restored = True
        for snapshot in reversed(self.files):
            if errors and snapshot.path == self.target and snapshot.content is None:
                # 清理服务失败时保留唯一可用的 stop/disable 入口，便于重试。
                errors.append(f"retained init script {self.target}")
                continue
            try:
                snapshot.restore()
            except Exception as exc:
                restored = False
                errors.append(f"{snapshot.path} ({scrub_text_for_log(exc)})")
        if restored:
            if self.startup_changed and self.startup == "enabled":
                recover(self.command("enable"))
            elif self.startup_changed and self.startup == "enabled-runtime":
                recover(["systemctl", "enable", "--runtime", str(self.target)])
            if self.runtime_attempted and self.active:
                recover(self.command("restart"))
        return errors


def _rollback_services(plugin: str, changes: list[_ServiceChange], failure: Exception) -> None:
    errors = [error for change in reversed(changes) for error in change.rollback()]
    if errors:
        raise RuntimeError(
            f"{plugin} rollback failed: {', '.join(errors)}. Original error: {scrub_text_for_log(failure)}"
        ) from failure


def install_middleware(payload: dict[str, Any], config: AgentConfig, dry_run: bool = False) -> dict[str, Any]:
    """安装连接中间层插件资产。"""

    if payload.get("plugin") == "mimic":
        return install_mimic(payload, config, dry_run=dry_run)
    if payload.get("plugin") != "udp2raw":
        raise ValueError("unsupported middleware plugin")
    return install_udp2raw(config, dry_run=dry_run)


def install_mimic(payload: dict[str, Any], config: AgentConfig, dry_run: bool = False) -> dict[str, Any]:
    """从官方 GitHub latest release 安装 mimic。"""

    if mimic_service_backend() != "systemd":
        raise RuntimeError("mimic middleware requires a systemd Linux node")
    validate_mimic_install_environment()
    if dry_run:
        return {"changed": False, "dry_run": True, "source": "github_latest", "backend": "systemd"}
    ensure_mimic_layout()
    return install_mimic_from_github_latest(payload, dry_run=dry_run)


def install_mimic_from_github_latest(payload: dict[str, Any], dry_run: bool = False) -> dict[str, Any]:
    """从 mimic 官方 GitHub release 选择、下载并安装本机匹配的 deb 包。"""

    repo = str(payload.get("repo") or "hack3ric/mimic")
    if repo != "hack3ric/mimic":
        raise ValueError("unsupported mimic release repository")
    proxy_url = validate_proxy_url(payload.get("github_proxy_url"))
    release = fetch_github_release(repo, bool(payload.get("allow_prerelease")), proxy_url)
    os_release = read_os_release()
    codename = os_release.get("VERSION_CODENAME") or os_release.get("UBUNTU_CODENAME")
    arch = deb_arch(platform.machine())
    assets = select_mimic_release_assets(release, codename, arch)
    if dry_run:
        return {
            "changed": False,
            "dry_run": True,
            "plugin": "mimic",
            "source": "github_latest",
            "release": release.get("tag_name"),
            "assets": [asset["name"] for asset in assets],
        }
    with tempfile.TemporaryDirectory(prefix="link42-mimic-") as tmp_dir:
        tmp_path = Path(tmp_dir)
        package_paths = []
        for asset in assets:
            package_path = download_release_asset(asset, tmp_path, proxy_url)
            sha_asset = find_sha256_asset(release, asset["name"])
            sha_path = download_release_asset(sha_asset, tmp_path, proxy_url)
            verify_sha256_file(package_path, sha_path)
            package_paths.append(package_path)
        install_env = {"DEBIAN_FRONTEND": "noninteractive"}
        commands = []
        commands.append(run_command(["apt-get", "update"], True, timeout=300, env=install_env))
        repair_apt_state(commands, install_env)
        run_apt_command_with_repair(
            commands,
            ["apt-get", "install", "-y", *mimic_install_dependency_packages()],
            install_env,
            timeout=900,
        )
        for header_packages in mimic_kernel_header_package_groups():
            commands.append(run_command(["apt-get", "install", "-y", *header_packages], True, timeout=900, env=install_env))
            if commands[-1]["returncode"] == 0:
                break
        commands.append(run_command(["dpkg", "-i", *[str(path) for path in package_paths]], True, timeout=900, env=install_env))
        if commands[-1]["returncode"] != 0:
            commands.append(run_command(["apt-get", "-f", "install", "-y"], True, timeout=900, env=install_env))
            if commands[-1]["returncode"] != 0:
                commands.append(run_command(["dpkg", "--configure", "-a"], True, timeout=900, env=install_env))
                commands.append(run_command(["apt-get", "-f", "install", "-y"], True, timeout=900, env=install_env))
        commands.append(run_command(["systemctl", "daemon-reload"], True))
        health = mimic_runtime_health()
        if not health["ready"]:
            if mimic_reboot_required(health):
                return {
                    "plugin": "mimic",
                    "source": "github_latest",
                    "repo": repo,
                    "release": release.get("tag_name"),
                    "assets": [asset["name"] for asset in assets],
                    "changed": True,
                    "installed": True,
                    "ready": False,
                    "reboot_required": True,
                    "health": health,
                    "commands": commands,
                    "message": "mimic installed, but the DKMS module is built for a different installed kernel; reboot into the new kernel to enable mimic",
                }
            raise RuntimeError(f"mimic installation did not pass health checks: {json.dumps(health, ensure_ascii=False)}")
        version_result = run_command(["mimic", "--version"], False)
    return {
        "plugin": "mimic",
        "source": "github_latest",
        "repo": repo,
        "release": release.get("tag_name"),
        "assets": [asset["name"] for asset in assets],
        "changed": True,
        "installed": True,
        "version": version_result.get("stdout", "").strip(),
        "commands": commands + [version_result],
    }


def mimic_reboot_required(health: dict[str, Any]) -> bool:
    """判断 mimic 是否已装好但需要重启进 DKMS 已构建的内核。"""

    checks = health.get("checks") or {}
    packages = checks.get("packages") or {}
    dkms_status = str(checks.get("dkms_status") or "")
    return (
        bool(checks.get("binary"))
        and all(packages.get(package) == "ii" for package in ["mimic", "mimic-dkms"])
        and bool(checks.get("systemd_unit"))
        and bool(checks.get("user"))
        and not bool(checks.get("module"))
        and ": installed" in dkms_status
    )


def repair_apt_state(commands: list[dict[str, Any]], install_env: dict[str, str]) -> None:
    """修复上一次 apt/dpkg 半安装状态，避免基础依赖安装被历史残留打断。"""

    commands.append(run_command(["dpkg", "--configure", "-a"], True, timeout=900, env=install_env))
    commands.append(run_command(["apt-get", "-f", "install", "-y"], True, timeout=900, env=install_env))


def run_apt_command_with_repair(
    commands: list[dict[str, Any]],
    command: list[str],
    install_env: dict[str, str],
    *,
    timeout: int = 900,
) -> dict[str, Any]:
    """执行关键 apt 命令；失败时修复 dpkg 状态并重试一次。"""

    result = run_command(command, True, timeout=timeout, env=install_env)
    commands.append(result)
    if result["returncode"] == 0:
        return result
    repair_apt_state(commands, install_env)
    retry = run_command(command, True, timeout=timeout, env=install_env)
    commands.append(retry)
    if retry["returncode"] != 0:
        raise RuntimeError(command_failure_message(retry))
    return retry


def command_failure_message(result: dict[str, Any]) -> str:
    """把失败的系统命令结果整理成可读异常信息。"""

    output = "\n".join(str(result.get(key) or "").strip() for key in ["stdout", "stderr"] if result.get(key))
    suffix = f"\n{output}" if output else ""
    return f"command failed: {' '.join(result['command'])}{suffix}"


def validate_mimic_install_environment() -> None:
    """校验当前系统是否满足官方 mimic deb 安装的基础条件。"""

    os_release = read_os_release()
    distro = (os_release.get("ID") or "").lower()
    if distro not in {"debian", "ubuntu"}:
        raise RuntimeError("mimic installer currently supports Debian/Ubuntu only")
    if not kernel_newer_than(platform.release(), 6, 1):
        raise RuntimeError("mimic install requires Linux kernel newer than 6.1")
    if not shutil.which("dpkg") or not shutil.which("apt-get"):
        raise RuntimeError("mimic install requires dpkg and apt-get")
    deb_arch(platform.machine())


def mimic_install_dependency_packages() -> list[str]:
    """返回 mimic DKMS 构建所需的必装基础依赖。"""

    return ["dkms", "dwarves", "bubblewrap"]


def mimic_kernel_header_package_groups(release: str | None = None, machine: str | None = None) -> list[list[str]]:
    """返回可尝试安装的 kernel headers 包组合。

    云厂商或发行版 cloud kernel 不一定提供精确的 linux-headers-$(uname -r) 包。
    headers 是 DKMS 能否构建的关键条件，但不能阻断基础依赖和 mimic 包安装流程；
    后续 runtime health 会明确暴露模块是否可用。
    """

    kernel_release = release or platform.release()
    arch = deb_arch(machine or platform.machine())
    groups = [[f"linux-headers-{kernel_release}"]]
    if "cloud" in kernel_release:
        groups.append([f"linux-headers-cloud-{arch}"])
    groups.append([f"linux-headers-{arch}"])
    return groups


def deb_arch(machine: str) -> str:
    """把 platform.machine() 结果转换为 Debian 包架构名。"""

    machine = machine.lower()
    if machine in {"x86_64", "amd64"}:
        return "amd64"
    if machine in {"aarch64", "arm64"}:
        return "arm64"
    raise RuntimeError(f"unsupported mimic architecture: {machine}")


def validate_proxy_url(value: Any) -> str | None:
    """校验可选 GitHub 代理前缀，空值返回空。"""

    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    if any(char.isspace() or ord(char) < 0x20 or ord(char) == 0x7F or char in "'\"\\" for char in text):
        raise ValueError("github proxy url must not contain whitespace or quotes")
    try:
        parsed = urlsplit(text)
        port = parsed.port
        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
            or (port is not None and not 1 <= port <= 65535)
        ):
            raise ValueError("invalid proxy URL")
    except ValueError as exc:
        raise ValueError("github proxy url must be an HTTP(S) URL without credentials, query or fragment") from exc
    return text.rstrip("/") + "/"


def proxied_url(url: str, proxy_url: str | None) -> str:
    """按配置把下载地址转换为直连或代理后的地址。"""

    return f"{proxy_url}{url}" if proxy_url else url


def fetch_github_release(repo: str, allow_prerelease: bool, proxy_url: str | None) -> dict[str, Any]:
    """读取 GitHub latest release 元数据，代理失败时保留错误信息。"""

    api_url = f"https://api.github.com/repos/{repo}/releases/latest"
    errors: list[str] = []
    for url in [api_url, proxied_url(api_url, proxy_url)] if proxy_url else [api_url]:
        try:
            request_obj = request.Request(
                url,
                headers={
                    "Accept": "application/vnd.github+json",
                    "User-Agent": "link42-agent",
                },
            )
            with request.urlopen(request_obj, timeout=60) as response:
                try:
                    metadata = response.read(MAX_MIMIC_METADATA_BYTES + 1)
                except TypeError:  # compatibility with minimal custom response objects
                    metadata = response.read()
                if len(metadata) > MAX_MIMIC_METADATA_BYTES:
                    raise RuntimeError("GitHub release metadata is too large")
                release = json.loads(metadata.decode("utf-8"))
            if release.get("prerelease") and not allow_prerelease:
                raise RuntimeError("latest mimic release is a prerelease")
            return release
        except Exception as exc:  # noqa: BLE001
            errors.append(str(exc))
    raise RuntimeError(f"failed to fetch GitHub release: {'; '.join(errors)}")


def select_mimic_release_assets(release: dict[str, Any], codename: str | None, arch: str) -> list[dict[str, Any]]:
    """从 release assets 中选择当前发行版和架构需要的 mimic 包。"""

    if not codename:
        raise RuntimeError("missing distro codename for mimic release asset selection")
    assets = release.get("assets") or []
    available_codenames = available_mimic_release_codenames(assets, arch)
    selected = []
    for package in ["mimic-dkms", "mimic"]:
        pattern = re.compile(rf"^{re.escape(codename)}_{re.escape(package)}_.+_{re.escape(arch)}\.deb$")
        matches = [asset for asset in assets if pattern.match(str(asset.get("name") or ""))]
        if not matches:
            if codename not in available_codenames:
                available = ", ".join(available_codenames) or "none"
                raise RuntimeError(
                    f"official mimic release {release.get('tag_name') or ''} does not provide {codename} {arch} packages; "
                    f"available codenames for {arch}: {available}"
                )
            raise RuntimeError(f"missing official mimic release asset for {codename} {package} {arch}")
        selected.append(matches[0])
    return selected


def available_mimic_release_codenames(assets: list[dict[str, Any]], arch: str) -> list[str]:
    """返回 release 中当前架构可安装的 mimic 发行版代号。"""

    codenames: set[str] = set()
    for asset in assets:
        name = str(asset.get("name") or "")
        match = re.match(rf"^([a-z0-9]+)_mimic(?:-dkms)?_.+_{re.escape(arch)}\.deb$", name)
        if match:
            codenames.add(match.group(1))
    return sorted(codenames)


def mimic_official_release_codename_supported(codename: str | None) -> bool:
    """判断当前发行版代号是否有官方 mimic 预编译安装资产。"""

    return bool(codename and codename.lower() in MIMIC_OFFICIAL_RELEASE_CODENAMES)


def find_sha256_asset(release: dict[str, Any], package_name: str) -> dict[str, Any]:
    """查找指定 deb 包对应的 sha256 校验文件。"""

    sha_name = f"{package_name}.sha256"
    for asset in release.get("assets") or []:
        if asset.get("name") == sha_name:
            return asset
    raise RuntimeError(f"missing sha256 asset for {package_name}")


def download_release_asset(asset: dict[str, Any], directory: Path, proxy_url: str | None) -> Path:
    """下载 release asset 到临时目录，并限制文件名和来源地址。"""

    name = str(asset.get("name") or "")
    if not re.fullmatch(r"[A-Za-z0-9_.:+~-]+", name):
        raise ValueError("release asset name contains unsupported characters")
    url = str(asset.get("browser_download_url") or "")
    if not url.startswith("https://github.com/"):
        raise ValueError("release asset download url must be a GitHub URL")
    target = directory / name
    expected_size = asset.get("size")
    if expected_size is not None:
        if isinstance(expected_size, bool) or not isinstance(expected_size, int) or expected_size < 0:
            raise ValueError("release asset size is invalid")
        if expected_size > MAX_MIMIC_ASSET_BYTES:
            raise ValueError("release asset is too large")
    temporary: Path | None = None
    try:
        with request.urlopen(proxied_url(url, proxy_url), timeout=180) as response:
            content_length = response.headers.get("Content-Length")
            advertised_size = None
            if content_length is not None:
                try:
                    advertised_size = int(content_length)
                except ValueError as exc:
                    raise RuntimeError("invalid release asset Content-Length") from exc
                if advertised_size < 0 or advertised_size > MAX_MIMIC_ASSET_BYTES:
                    raise RuntimeError("release asset is too large")
                if expected_size is not None and advertised_size != expected_size:
                    raise RuntimeError("release asset size mismatch")
            with tempfile.NamedTemporaryFile(
                mode="wb", prefix=f".{name}.", suffix=".tmp", dir=directory, delete=False,
            ) as handle:
                temporary = Path(handle.name)
                downloaded = 0
                while True:
                    chunk = response.read(1024 * 1024)
                    if not chunk:
                        break
                    downloaded += len(chunk)
                    maximum = expected_size if expected_size is not None else MAX_MIMIC_ASSET_BYTES
                    if downloaded > maximum:
                        raise RuntimeError("release asset exceeds expected size")
                    handle.write(chunk)
                if expected_size is not None and downloaded != expected_size:
                    raise RuntimeError("release asset size mismatch")
                if advertised_size is not None and downloaded != advertised_size:
                    raise RuntimeError("release asset Content-Length mismatch")
                handle.flush()
                os.fsync(handle.fileno())
        os.replace(temporary, target)
        temporary = None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return target


def verify_sha256_file(package_path: Path, sha_path: Path) -> None:
    """使用旁路 sha256 文件校验下载后的 deb 包。"""

    if sha_path.stat().st_size > 4096:
        raise RuntimeError(f"sha256 file is too large for {package_path.name}")
    fields = read_existing_text(sha_path).split()
    expected = fields[0].lower() if fields else ""
    if len(fields) > 2:
        expected = ""
    if not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise RuntimeError(f"invalid sha256 file for {package_path.name}")
    digest = hashlib.sha256()
    with package_path.open("rb") as package:
        for chunk in iter(lambda: package.read(1024 * 1024), b""):
            digest.update(chunk)
    actual = digest.hexdigest()
    if not expected or actual != expected:
        raise RuntimeError(f"sha256 mismatch for {package_path.name}")


def apply_mimic(payload: dict[str, Any], dry_run: bool = False) -> dict[str, Any]:
    """安装或替换指定连接的过滤规则。"""

    if mimic_service_backend() != "systemd":
        raise RuntimeError("mimic middleware requires a systemd Linux node")
    if not dry_run and not shutil.which("mimic"):
        raise RuntimeError("mimic is not installed on this node")
    return mimic_service_action(payload, "apply", dry_run=dry_run)


def start_mimic(payload: dict[str, Any], dry_run: bool = False) -> dict[str, Any]:
    """恢复本连接的暂停片段，不连带开启其他暂停的连接。"""

    return mimic_service_action(payload, "start", dry_run=dry_run)


def stop_mimic(payload: dict[str, Any], dry_run: bool = False) -> dict[str, Any]:
    """暂停本连接的过滤规则，保留同网卡其他连接和手工配置。"""

    return mimic_service_action(payload, "stop", dry_run=dry_run)


def delete_mimic(payload: dict[str, Any], dry_run: bool = False) -> dict[str, Any]:
    """清除活动或暂停的规则，仅在网卡上已无配置时停用服务。"""

    return mimic_service_action(payload, "delete", dry_run=dry_run)


def status_mimic(payload: dict[str, Any]) -> dict[str, Any]:
    """查询指定 mimic 绑定网卡服务是否处于 active 状态。"""

    bind_interface = validate_mimic_interface(str(payload["bind_interface"]))
    if payload.get("instance"):
        instance = validate_instance_name(payload["instance"])
        if managed_child_path(MIMIC_CONFIG_DIR, bind_interface, f"{instance}.paused").exists():
            return {"returncode": 3, "stdout": "inactive", "stderr": "", "paused": True}
    return run_command(["systemctl", "is-active", mimic_unit_name(bind_interface)], True)


def apply_udp2raw(payload: dict[str, Any], dry_run: bool = False) -> dict[str, Any]:
    """写入 udp2raw 单实例配置并重启服务。"""

    args = build_udp2raw_args(payload)
    mode = validate_mode(str(payload["mode"]))
    instance = validate_instance_name(str(payload["instance"]))
    config_file = config_file_for_mode(mode)
    if dry_run:
        preview = build_udp2raw_args({**payload, "password": "***"})
        return {"changed": False, "dry_run": True, "args": preview, "config_file": str(config_file)}
    backend = udp2raw_service_backend()
    if backend not in {"systemd", "openwrt-procd"}:
        raise RuntimeError("udp2raw middleware requires systemd or OpenWrt procd")
    ensure_managed_directory(UDP2RAW_CONFIG_DIR)
    config = _ManagedFile.capture(config_file)
    init = None
    if backend == "openwrt-procd":
        ensure_managed_directory(OPENWRT_INIT_DIR)
        init = _ManagedFile.capture(init_path(mode, instance))
    service = _ServiceChange.capture(init.path if init else unit_name(mode, instance))
    config.check_current()
    upsert_instance(config_file, instance, args)
    try:
        service.record_write(config)
        if init:
            init.check_current()
            write_openwrt_init(mode, instance)
            service.record_write(init)
        commands = apply_service(service)
    except Exception as failure:
        _rollback_services("udp2raw", [service], failure)
        raise
    return {"changed": True, "mode": mode, "instance": instance, "config_file": str(config_file), "commands": commands}


def start_udp2raw(payload: dict[str, Any], dry_run: bool = False) -> dict[str, Any]:
    """启动指定 udp2raw 实例。"""

    return service_action(payload, "start", dry_run=dry_run)


def stop_udp2raw(payload: dict[str, Any], dry_run: bool = False) -> dict[str, Any]:
    """停止指定 udp2raw 实例。"""

    return service_action(payload, "stop", dry_run=dry_run)


def delete_udp2raw(payload: dict[str, Any], dry_run: bool = False) -> dict[str, Any]:
    """删除指定 udp2raw 实例配置和对应服务。"""

    instance = validate_instance_name(str(payload["instance"]))
    modes = payload_modes(payload)
    if dry_run:
        return {"changed": False, "dry_run": True, "instance": instance, "modes": modes}
    openwrt = udp2raw_service_backend() == "openwrt-procd"
    pending: list[tuple[_ServiceChange, _ManagedFile, _ManagedFile | None]] = []
    results = []
    try:
        for mode in modes:
            config = _ManagedFile.capture(config_file_for_mode(mode))
            init = _ManagedFile.capture(init_path(mode, instance)) if openwrt else None
            if not instance_exists(config.path, instance) and (not init or init.content is None):
                # 首次部署已取消，没有配置可恢复。仍需清理可能遗留的 systemd 链接。
                if not openwrt:
                    result = run_command(["systemctl", "disable", "--now", unit_name(mode, instance)], True)
                    if not service_unit_is_absent(result):
                        if result.get("returncode") != 0:
                            raise RuntimeError(command_failure_message(result))
                        results.append(result)
                continue
            if init and init.content is None:
                raise RuntimeError(f"udp2raw init script is missing: {init.path}")
            service = _ServiceChange.capture(init.path if init else unit_name(mode, instance))
            pending.append((service, config, init))
            if init:
                results.append(service.run(service.command("stop"), True))
                results.append(service.run(service.command("disable"), True))
            else:
                results.append(service.run(["systemctl", "disable", "--now", str(service.target)], True))
        # 延迟删除，旧任务的全部角色都停止、禁用成功后才动共享配置。
        for service, config, init in pending:
            config.check_current()
            remove_instance(config.path, instance)
            service.record_write(config)
            if init:
                init.check_current()
                init.path.unlink()
                service.record_write(init)
        results.extend(reload_services())
    except Exception as failure:
        _rollback_services("udp2raw", [item[0] for item in pending], failure)
        raise
    return {"changed": True, "instance": instance, "modes": modes, "commands": results}


def status_udp2raw(payload: dict[str, Any]) -> dict[str, Any]:
    """查询指定 udp2raw 实例在各角色配置中的服务状态。"""

    instance = validate_instance_name(str(payload["instance"]))
    return {mode: service_status(mode, instance) for mode in payload_modes(payload)}


def _restore_install_file(path: Path, backup: Path | None) -> None:
    """避免直接截断可执行文件。备份可能位于另一文件系统，先复制到目标目录。"""

    ensure_managed_directory(path.parent)
    if backup is None:
        path.unlink(missing_ok=True)
        return
    fd, name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".restore", dir=path.parent)
    temporary = Path(name)
    try:
        os.close(fd)
        shutil.copy2(backup, temporary)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def install_udp2raw(config: AgentConfig, dry_run: bool = False) -> dict[str, Any]:
    """从主控下载匹配架构的 udp2raw 二进制并安装本机服务后端。"""

    backend = udp2raw_service_backend()
    if backend not in ["systemd", "openwrt-procd"]:
        raise RuntimeError("udp2raw middleware requires systemd or OpenWrt procd")
    asset = detect_udp2raw_asset()
    if dry_run:
        return {"changed": False, "dry_run": True, "asset": asset, "backend": backend}
    targets = [(UDP2RAW_BIN, "binary")]
    if backend == "systemd":
        targets.extend([
            (UDP2RAW_LIBEXEC, "wrapper"),
            (UDP2RAW_SERVER_UNIT, "server.service"),
            (UDP2RAW_CLIENT_UNIT, "client.service"),
        ])
    if len({path for path, _ in targets}) != len(targets):
        raise ValueError("udp2raw installation paths must be distinct")
    ensure_udp2raw_layout()
    backup_dir = Path(tempfile.mkdtemp(prefix="link42-udp2raw-install-", dir=str(UDP2RAW_BIN.parent)))
    backups: dict[Path, Path | None] = {}
    touched: list[Path] = []
    reload_attempted = False
    try:
        # 完成整组备份前不写安装目标，备份自身失败时也不回写尚未变更的文件。
        for path, name in targets:
            try:
                metadata = path.lstat()
            except FileNotFoundError:
                backups[path] = None
                continue
            if not stat.S_ISREG(metadata.st_mode):
                raise ValueError(f"udp2raw installation target must be a regular file: {path}")
            backup = backup_dir / name
            shutil.copy2(path, backup)
            backups[path] = backup
        touched.append(UDP2RAW_BIN)
        download_asset(config, asset, UDP2RAW_BIN)
        UDP2RAW_BIN.chmod(0o755)
        if backend == "systemd":
            touched.append(UDP2RAW_LIBEXEC)
            write_wrapper()
            touched.extend([UDP2RAW_SERVER_UNIT, UDP2RAW_CLIENT_UNIT])
            write_units()
            reload_attempted = True
        result = reload_services()
    except Exception as failure:
        errors = []
        for path in reversed(touched):
            try:
                _restore_install_file(path, backups[path])
            except Exception as exc:
                errors.append(f"{path} ({scrub_text_for_log(exc)})")
        if reload_attempted and not errors:
            try:
                reload_services()
            except Exception as exc:
                errors.append(f"daemon-reload ({scrub_text_for_log(exc)})")
        if errors:
            raise RuntimeError(
                f"udp2raw install rollback failed. Backups retained at {backup_dir}. "
                f"{', '.join(errors)}. Original error: {failure}"
            ) from failure
        try:
            shutil.rmtree(backup_dir)
        except OSError as exc:
            raise RuntimeError(f"{failure}. Failed to clean backup directory {backup_dir}: {exc}") from failure
        raise
    shutil.rmtree(backup_dir)
    return {"changed": True, "asset": asset, "binary": str(UDP2RAW_BIN), "backend": backend, "service_reload": result}


def detect_udp2raw_asset() -> str:
    """按 CPU 架构和 AES 能力选择主控内置的 udp2raw 二进制资产。"""

    machine = platform.machine().lower()
    if machine in ["x86_64", "amd64"]:
        return "udp2raw_amd64_hw_aes" if cpu_has_aes() else "udp2raw_amd64"
    if machine in ["i386", "i486", "i586", "i686"]:
        return "udp2raw_x86_asm_aes" if cpu_has_aes() else "udp2raw_x86"
    if machine in ["aarch64", "arm64"] or machine.startswith("arm"):
        return "udp2raw_arm"
    if machine.startswith("mips"):
        return "udp2raw_mips24kc_le" if machine_endian() == "le" else "udp2raw_mips24kc_be"
    raise RuntimeError(f"unsupported udp2raw architecture: {machine}")


def cpu_has_aes() -> bool:
    """从 /proc/cpuinfo 判断当前 CPU 是否声明 AES 指令能力。"""

    cpuinfo = Path("/proc/cpuinfo")
    if not cpuinfo.exists():
        return False
    return " aes " in f" {cpuinfo.read_text(encoding='utf-8', errors='ignore').lower()} "


def machine_endian() -> str:
    """返回当前机器字节序，用于选择 mips udp2raw 资产。"""

    return "le" if sys.byteorder == "little" else "be"


def download_asset(config: AgentConfig, asset: str, target: Path) -> None:
    """从主控下载中间层内置二进制资产并原子替换目标文件。"""

    url = f"/api/agent/plugins/udp2raw/assets/{asset}"
    http_request = request.Request(
        f"{config.server_url.rstrip('/')}{url}",
        headers={
            "Accept": "application/octet-stream",
            "X-Link42-Node-ID": str(config.node_id),
            "X-Link42-Agent-Token": config.token,
        },
    )
    ensure_managed_directory(target.parent)
    fd, tmp_name = tempfile.mkstemp(prefix="udp2raw-", dir=str(target.parent))
    fd_owned = True
    try:
        with open_controller_asset(http_request, timeout=60) as response:
            expected_sha256 = str(response.headers.get("X-Link42-Asset-SHA256") or "").strip().lower()
            if not re.fullmatch(r"[0-9a-f]{64}", expected_sha256):
                raise RuntimeError("udp2raw asset response is missing a valid SHA-256")
            content_length = getattr(response, "headers", {}).get("Content-Length")
            advertised_size = None
            if content_length is not None:
                try:
                    advertised_size = int(content_length)
                    if advertised_size < 0 or advertised_size > MAX_UDP2RAW_ASSET_BYTES:
                        raise RuntimeError("udp2raw asset is too large")
                except ValueError as exc:
                    raise RuntimeError("invalid udp2raw asset Content-Length") from exc
            with os.fdopen(fd, "wb") as handle:
                fd_owned = False
                downloaded = 0
                digest = hashlib.sha256()
                while True:
                    chunk = response.read(1024 * 1024)
                    if not chunk:
                        break
                    downloaded += len(chunk)
                    if downloaded > MAX_UDP2RAW_ASSET_BYTES:
                        raise RuntimeError("udp2raw asset is too large")
                    digest.update(chunk)
                    handle.write(chunk)
                if advertised_size is not None and downloaded != advertised_size:
                    raise RuntimeError("udp2raw asset Content-Length mismatch")
                if digest.hexdigest() != expected_sha256:
                    raise RuntimeError("udp2raw asset sha256 mismatch")
                handle.flush()
                os.fsync(handle.fileno())
        Path(tmp_name).replace(target)
    finally:
        if fd_owned:
            os.close(fd)
        if Path(tmp_name).exists():
            Path(tmp_name).unlink()


def ensure_udp2raw_layout() -> None:
    """创建 udp2raw 二进制、配置和服务文件需要的目录结构。"""

    backend = udp2raw_service_backend()
    ensure_managed_directory(UDP2RAW_BIN.parent)
    ensure_managed_directory(UDP2RAW_CONFIG_DIR)
    if backend == "systemd":
        ensure_managed_directory(UDP2RAW_LIBEXEC.parent)
        ensure_managed_directory(UDP2RAW_SERVER_UNIT.parent)
        ensure_managed_directory(UDP2RAW_CLIENT_UNIT.parent)
    if backend == "openwrt-procd":
        ensure_managed_directory(OPENWRT_INIT_DIR)


def write_wrapper() -> None:
    """写入 systemd 后端读取实例配置并启动 udp2raw 的包装脚本。"""

    config_root = shell_quote(str(UDP2RAW_CONFIG_DIR))
    binary_path = shell_quote(str(UDP2RAW_BIN))
    atomic_write_text(UDP2RAW_LIBEXEC, systemd_wrapper(config_root, binary_path), mode=0o700)


def write_units() -> None:
    """写入 systemd 模板 unit，用于管理 udp2raw server/client 实例。"""

    for mode, path in [("server", UDP2RAW_SERVER_UNIT), ("client", UDP2RAW_CLIENT_UNIT)]:
        atomic_write_text(path,
            f"""[Unit]
Description=Link42 udp2raw {mode} instance %i
After=network.target
Wants=network.target

[Service]
Type=simple
ExecStart={UDP2RAW_LIBEXEC} {mode} %i
User=root
Group=root
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=multi-user.target
""",
            mode=0o644,
        )


def build_udp2raw_args(payload: dict[str, Any]) -> str:
    """把任务 payload 渲染成 udp2raw 命令行参数。"""

    mode = validate_mode(str(payload["mode"]))
    listen_host = validate_udp2raw_ip(str(payload["listen_host"]), "udp2raw listen host")
    listen_port = validate_udp2raw_port(payload["listen_port"], "udp2raw listen port")
    remote_host = validate_udp2raw_ip(str(payload["remote_host"]), "udp2raw remote host")
    remote_port = validate_udp2raw_port(payload["remote_port"], "udp2raw remote port")
    if not isinstance(payload["password"], str):
        raise ValueError("udp2raw password must be a string")
    password = shell_quote(validate_udp2raw_password(payload["password"]))
    raw_mode = validate_udp2raw_raw_mode(str(payload.get("raw_mode") or "faketcp"))
    cipher_mode = validate_udp2raw_cipher_mode(str(payload.get("cipher_mode") or "xor"))
    auth_mode = validate_udp2raw_auth_mode(str(payload.get("auth_mode") or "md5"))
    args = [
        "-s" if mode == "server" else "-c",
        f"-l{format_udp2raw_endpoint(listen_host, listen_port)}",
        f"-r{format_udp2raw_endpoint(remote_host, remote_port)}",
        f"-k {password}",
        f"--raw-mode {raw_mode}",
        f"--cipher-mode {cipher_mode}",
        f"--auth-mode {auth_mode}",
        # 工具的 info 级别会输出启动参数。新实例仅保留警告及以上日志。
        "--log-level 3",
    ]
    if payload.get("auto_rule", True):
        args.append(auto_rule_arg())
    return " ".join(args)


def validate_udp2raw_ip(value: str, field_name: str) -> str:
    """校验 udp2raw 地址并返回压缩后的 IP 字面量。"""

    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError as exc:
        raise ValueError(f"{field_name} must be an IPv4 or IPv6 address") from exc
    scope_id = getattr(address, "scope_id", None)
    if scope_id is not None:
        validate_interface_name(scope_id, f"{field_name} IPv6 zone")
    return address.compressed


def validate_udp2raw_port(value: Any, field_name: str) -> int:
    """校验 udp2raw 端口；ICMP 模式仍使用端口作为本地绑定和会话标识。"""

    port = int(value)
    if port < 1 or port > 65535:
        raise ValueError(f"{field_name} must be between 1 and 65535")
    return port


def validate_udp2raw_raw_mode(value: str) -> str:
    """限制 udp2raw raw-mode 为 Link42 支持的模式。"""

    if value not in {"faketcp", "udp", "icmp"}:
        raise ValueError("udp2raw raw mode must be faketcp, udp, or icmp")
    return value


def validate_udp2raw_cipher_mode(value: str) -> str:
    """限制 udp2raw cipher-mode 为 Link42 表单支持的模式。"""

    if value not in {"xor", "aes128cbc", "none"}:
        raise ValueError("udp2raw cipher mode must be xor, aes128cbc, or none")
    return value


def validate_udp2raw_auth_mode(value: str) -> str:
    """限制 udp2raw auth-mode 为 Link42 表单支持的模式。"""

    if value not in {"hmac_sha1", "md5", "crc32", "simple", "none"}:
        raise ValueError("udp2raw auth mode must be hmac_sha1, md5, crc32, simple, or none")
    return value


def format_udp2raw_endpoint(host: str, port: int) -> str:
    """渲染 udp2raw 的 host:port 参数，并为 IPv6 地址补方括号。"""

    ip = ipaddress.ip_address(host)
    host_text = f"[{ip.compressed}]" if ip.version == 6 else ip.compressed
    return f"{host_text}:{port}"


def auto_rule_arg() -> str:
    """返回当前服务后端适用的 udp2raw 防火墙辅助参数。"""

    return "-a"


def shell_quote(value: str) -> str:
    """为写入配置文件的 shell 参数做单引号转义。"""

    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ValueError("udp2raw password must not contain control characters")
    return "'" + value.replace("'", "'\\''") + "'"


def config_file_for_mode(mode: str) -> Path:
    """按 udp2raw 角色返回对应实例配置文件路径。"""

    if mode not in ["server", "client"]:
        raise ValueError("udp2raw mode must be server or client")
    return UDP2RAW_CONFIG_DIR / mode


def unit_name(mode: str, instance: str) -> str:
    """生成 systemd udp2raw 实例 unit 名称。"""

    return f"{validate_service_prefix()}-{validate_mode(mode)}@{validate_instance_name(instance)}.service"


def init_name(mode: str, instance: str) -> str:
    """生成 OpenWrt procd init 脚本名称。"""

    return f"{validate_service_prefix()}-{validate_mode(mode)}-{validate_instance_name(instance)}"


def validate_service_prefix() -> str:
    """校验 udp2raw 服务前缀，允许测试环境与生产实例隔离。"""

    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", UDP2RAW_SERVICE_PREFIX):
        raise ValueError("udp2raw service prefix contains unsupported characters")
    return UDP2RAW_SERVICE_PREFIX


def init_path(mode: str, instance: str) -> Path:
    """生成 OpenWrt procd init 脚本路径。"""

    return OPENWRT_INIT_DIR / init_name(mode, instance)


def validate_instance_name(instance: object) -> str:
    """校验中间层实例名只包含服务名安全字符。"""

    return validate_managed_instance_name(instance, "udp2raw instance")


def udp2raw_service_backend() -> str:
    """检测 udp2raw 应使用 systemd、OpenWrt procd 还是不支持。"""

    manager = detect_service_manager(run_command)
    if isinstance(manager, OpenWrtUciManager):
        return "openwrt-procd"
    if shutil.which("systemctl"):
        return "systemd"
    return "unsupported"


def service_command(mode: str, instance: str, action: str) -> list[str]:
    """生成当前后端执行 udp2raw 服务动作的命令。"""

    if udp2raw_service_backend() == "openwrt-procd":
        return [str(init_path(mode, instance)), action]
    return ["systemctl", action, unit_name(mode, instance)]


def apply_service(service: _ServiceChange) -> list[dict[str, Any]]:
    """启用并重启指定 udp2raw 实例服务。"""

    results = []
    if isinstance(service.target, str):
        results.append(service.run(["systemctl", "daemon-reload"]))
    results.append(service.run(service.command("enable")))
    results.append(service.run(service.command("restart")))
    return results


def _no_init_or_instance(mode: str, instance: str) -> bool:
    """部署前已取消的 OpenWrt 实例没有 init 脚本，也没有本地配置。"""

    return not init_path(mode, instance).exists() and not instance_exists(config_file_for_mode(mode), instance)


def _absent_service(result: dict[str, Any], mode: str, instance: str) -> bool:
    """缺少服务单元但仍有配置时不能按清理完成处理。"""

    return service_unit_is_absent(result) and not instance_exists(config_file_for_mode(mode), instance)


def reload_services() -> list[dict[str, Any]]:
    """在需要时重新加载服务管理器配置。"""

    if udp2raw_service_backend() == "systemd":
        return [_checked_service_command(["systemctl", "daemon-reload"])]
    return []


def service_status(mode: str, instance: str) -> dict[str, Any]:
    """查询指定 udp2raw 实例服务状态。"""

    if udp2raw_service_backend() == "openwrt-procd":
        return normalize_openwrt_result(run_command([str(init_path(mode, instance)), "status"], True))
    return run_command(["systemctl", "is-active", unit_name(mode, instance)], True)


def normalize_openwrt_result(result: dict[str, Any]) -> dict[str, Any]:
    """清理 rc.common 成功时仍输出到 stderr 的误导性文本。"""

    stderr = str(result.get("stderr") or "")
    if result.get("returncode") == 0 and stderr.strip().rstrip(".") == "Command failed: Not found":
        return {**result, "stderr": ""}
    return result


def payload_from_config(mode: str, instance: str) -> Optional[dict[str, Any]]:
    """从本机 udp2raw 配置反解析指定实例 payload。"""

    args = instance_args_from_config(config_file_for_mode(mode), instance)
    if not args:
        return None
    return parse_udp2raw_args(mode, instance, args)


def instance_args_from_config(path: Path, instance: str) -> Optional[str]:
    """从实例配置文件中读取指定实例的命令行参数。"""

    if not path.exists():
        return None
    for line in read_managed_middleware_text(path).splitlines():
        parts = line.split(maxsplit=1)
        key = parts[0].removesuffix("=") if parts else ""
        if key == instance and len(parts) > 1:
            return parts[1]
    return None


def parse_udp2raw_args(mode: str, instance: str, args: str) -> dict[str, Any]:
    """把已有 udp2raw 命令行参数反解析为结构化 payload。"""

    payload: dict[str, Any] = {"mode": mode, "instance": instance, "auto_rule": False}
    tokens = shlex.split(args)
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token in ("-k", "--key"):
            # 跳过密码，不能把它的内容误认为参数，也不将其返回主控。
            index += 1
        elif token in ("-a", "--keep-rule"):
            payload["auto_rule"] = True
        elif token.startswith("-l"):
            payload["listen_host"], payload["listen_port"] = split_host_port(token[2:])
        elif token.startswith("-r"):
            payload["remote_host"], payload["remote_port"] = split_host_port(token[2:])
        elif token == "--raw-mode" and index + 1 < len(tokens):
            payload["raw_mode"] = tokens[index + 1]
            index += 1
        elif token == "--cipher-mode" and index + 1 < len(tokens):
            payload["cipher_mode"] = tokens[index + 1]
            index += 1
        elif token == "--auth-mode" and index + 1 < len(tokens):
            payload["auth_mode"] = tokens[index + 1]
            index += 1
        index += 1
    return payload


def split_host_port(value: str) -> tuple[str, int]:
    """拆分 udp2raw 参数中的 host:port，兼容方括号 IPv6。"""

    if value.startswith("[") and "]:" in value:
        host, port = value[1:].rsplit("]:", 1)
        return host, int(port)
    host, port = value.rsplit(":", 1)
    return host, int(port)


def write_openwrt_init(mode: str, instance: str) -> None:
    """写入 OpenWrt procd init 脚本，用于管理单个 udp2raw 实例。"""

    path = init_path(mode, instance)
    config = config_file_for_mode(mode)
    atomic_write_text(path,
        f"""#!/bin/sh /etc/rc.common

START=95
STOP=10
USE_PROCD=1

MODE={shell_quote(mode)}
INSTANCE={shell_quote(instance)}
CONFIG={shell_quote(str(config))}
UDP2RAW_BIN={shell_quote(str(UDP2RAW_BIN))}

start_service() {{
  procd_open_instance "$MODE-$INSTANCE"
  {procd_command()}
  procd_set_param respawn 10 5 5
  procd_set_param stdout 1
  procd_set_param stderr 1
  procd_close_instance
}}

stop_service() {{
  return 0
}}

reload_service() {{
  stop
  start
}}

status_service() {{
  if service_running "$MODE-$INSTANCE"; then
    echo "running"
    return 0
  fi
  echo "inactive"
  return 3
}}
""",
        mode=0o755,
    )


def upsert_instance(path: Path, instance: str, args: str) -> None:
    """在实例配置文件中新增或替换指定 udp2raw 实例参数。"""

    lines = []
    if path.exists():
        for line in read_managed_middleware_text(path).splitlines():
            key = line.split(None, 1)[0].removesuffix("=") if line.split() else ""
            if key != instance:
                lines.append(line)
    lines.append(f"{instance} {args}")
    content = "\n".join(lines).rstrip() + "\n"
    if len(content.encode("utf-8")) > MAX_MANAGED_MIDDLEWARE_CONFIG_BYTES:
        raise ValueError("managed udp2raw config is too large")
    atomic_write_text(path, content, mode=0o600)


def remove_instance(path: Path, instance: str) -> None:
    """从实例配置文件中移除指定 udp2raw 实例。"""

    if not path.exists():
        return
    lines = []
    for line in read_managed_middleware_text(path).splitlines():
        parts = line.split()
        key = parts[0].removesuffix("=") if parts else ""
        if key != instance:
            lines.append(line)
    if lines:
        atomic_write_text(path, "\n".join(lines).rstrip() + "\n", mode=0o600)
    else:
        path.unlink()


def service_action(payload: dict[str, Any], action: str, dry_run: bool = False) -> dict[str, Any]:
    """对 payload 指向的 udp2raw 实例执行 start/stop/status 等服务动作。"""

    instance = validate_instance_name(str(payload["instance"]))
    changed = False
    commands = []
    modes = payload_modes(payload)
    for mode in modes:
        if dry_run:
            commands.append({"command": service_command(mode, instance, action), "dry_run": True})
            continue
        openwrt = udp2raw_service_backend() == "openwrt-procd"
        if action == "stop" and openwrt and _no_init_or_instance(mode, instance):
            continue
        result = run_command(service_command(mode, instance, action), True)
        if openwrt:
            result = normalize_openwrt_result(result)
        elif action == "stop" and _absent_service(result, mode, instance):
            continue
        if int(result.get("returncode", 1)) != 0:
            raise RuntimeError(command_failure_message(result))
        commands.append(result)
        changed = True
    return {"changed": changed, "instance": instance, "modes": modes, "commands": commands}


def payload_modes(payload: dict[str, Any]) -> list[str]:
    """按任务 payload 判断本节点实际 udp2raw 角色；旧任务缺少 mode 时才回退扫描配置。"""

    mode = payload.get("mode")
    if mode:
        return [validate_mode(str(mode))]
    instance = validate_instance_name(str(payload["instance"]))
    modes = [mode for mode in ["server", "client"] if instance_exists(config_file_for_mode(mode), instance)]
    return modes or ["server", "client"]


def validate_mode(mode: str) -> str:
    """校验 udp2raw 角色只能是 server 或 client。"""

    if mode not in ["server", "client"]:
        raise ValueError("udp2raw mode must be server or client")
    return mode


def instance_exists(path: Path, instance: str) -> bool:
    """判断实例配置文件中是否存在指定 udp2raw 实例。"""

    if not path.exists():
        return False
    for line in read_managed_middleware_text(path).splitlines():
        parts = line.split()
        key = parts[0].removesuffix("=") if parts else ""
        if key == instance:
            return True
    return False


def mimic_service_backend() -> str:
    """检测当前节点是否支持以 systemd 方式运行 mimic。"""

    if udp2raw_service_backend() == "systemd":
        return "systemd"
    return "unsupported"


def ensure_mimic_layout() -> None:
    """创建 Link42 管理 mimic 配置所需目录并设置基础权限。"""

    ensure_managed_directory(MIMIC_CONFIG_DIR)
    ensure_managed_directory(MIMIC_SYSTEM_CONFIG_DIR)
    MIMIC_CONFIG_DIR.chmod(0o755)
    MIMIC_SYSTEM_CONFIG_DIR.chmod(0o755)


def write_mimic_system_config(path: Path, content: str) -> None:
    """写入 mimic 系统配置文件并设置可读权限。"""

    ensure_mimic_layout()
    atomic_write_text(path, content, mode=0o644)


def validate_mimic_interface(name: str) -> str:
    """校验 mimic 绑定接口名只包含安全字符。"""

    return validate_interface_name(name, "mimic bind interface")


def mimic_unit_name(bind_interface: str) -> str:
    """生成 mimic systemd 实例 unit 名称。"""

    return f"mimic@{validate_mimic_interface(bind_interface)}.service"


def mimic_instance_path(bind_interface: str, instance: str) -> Path:
    """返回 Link42 管理的单个 mimic 实例片段路径。"""

    interface_name = validate_mimic_interface(bind_interface)
    instance_name = validate_instance_name(instance)
    return managed_child_path(MIMIC_CONFIG_DIR, interface_name, f"{instance_name}.conf")


def mimic_system_config_path(bind_interface: str) -> Path:
    """返回受管 mimic 系统配置路径并拒绝符号链接穿越。"""

    interface_name = validate_mimic_interface(bind_interface)
    return managed_child_path(MIMIC_SYSTEM_CONFIG_DIR, f"{interface_name}.conf")


def build_mimic_snippet(payload: dict[str, Any]) -> str:
    """把任务 payload 渲染为单连接 mimic filter 配置片段。"""

    link_type = str(payload.get("link_type") or "eth")
    if link_type not in {"eth", "none"}:
        raise ValueError("mimic link_type must be eth or none")
    xdp_mode = str(payload.get("xdp_mode") or "skb")
    if xdp_mode not in {"auto", "native", "skb"}:
        raise ValueError("mimic xdp_mode must be auto, native, or skb")
    peer_host = str(payload["peer_host"])
    peer_port = int(payload["peer_port"])
    filter_origin = str(payload.get("filter_origin") or "remote")
    if filter_origin not in {"local", "remote"}:
        raise ValueError("mimic filter_origin must be local or remote")
    lines = [
        f"# instance {validate_instance_name(str(payload['instance']))}",
        f"link_type = {link_type}",
        f"xdp_mode = {xdp_mode}",
    ]
    if payload.get("handshake_interval") is not None:
        lines.append(f"handshake = {int(payload['handshake_interval'])}:")
    if payload.get("keepalive_interval") is not None:
        lines.append(f"keepalive = {int(payload['keepalive_interval'])}:::")
    if payload.get("padding") is not None:
        lines.append(f"padding = {int(payload['padding'])}")
    lines.append(f"filter = {filter_origin}={format_mimic_endpoint(peer_host, peer_port)}")
    return "\n".join(lines).rstrip() + "\n"


def format_mimic_endpoint(host: str, port: int) -> str:
    """把 IP 和端口格式化为 mimic filter 接受的 endpoint 字符串。"""

    ip = ipaddress.ip_address(host)
    scope_id = getattr(ip, "scope_id", None)
    if scope_id is not None:
        validate_interface_name(scope_id, "mimic IPv6 zone")
    host_text = f"[{ip.compressed}]" if ip.version == 6 else ip.compressed
    return f"{host_text}:{port}"


def render_mimic_config(bind_interface: str, instance: str | None = None, snippet: str | None = None) -> str:
    """合并原有 mimic 配置和 Link42 管理片段，生成最终系统配置。"""

    snippets: list[str] = []
    # 预演和实际写入都按实例名排除旧片段，不能按内容删除同内容的另一个实例。
    replaced = mimic_instance_path(bind_interface, instance) if instance else None
    directory = managed_child_path(MIMIC_CONFIG_DIR, validate_mimic_interface(bind_interface))
    if directory.exists():
        for path in sorted(directory.glob("*.conf")):
            if path == replaced:
                continue
            if path.is_symlink():
                raise ValueError("managed mimic snippet must not be a symbolic link")
            # 不能静默跳过损坏/不可读的其它连接片段：重写受管块会丢掉它们
            # 的 filter，并把单连接编辑变成同网卡其它连接的中断。
            snippets.append(read_managed_middleware_text(path).strip())
    if instance and snippet:
        snippets.append(snippet.strip())
    link42_block = ""
    if snippets:
        link42_block = f"{MIMIC_BLOCK_BEGIN}\n" + "\n\n".join(snippets).strip() + f"\n{MIMIC_BLOCK_END}\n"
    config_path = mimic_system_config_path(bind_interface)
    base = strip_mimic_link42_block(read_managed_middleware_text(config_path) if config_path.exists() else "")
    parts = [part for part in [base.strip(), link42_block.strip()] if part]
    rendered = "\n\n".join(parts).rstrip() + ("\n" if parts else "")
    if len(rendered.encode("utf-8")) > MAX_MANAGED_MIDDLEWARE_CONFIG_BYTES:
        raise ValueError("merged mimic config is too large")
    return rendered


def strip_mimic_link42_block(content: str) -> str:
    """移除配置中旧的 Link42 管理片段，保留用户自定义内容。"""

    pattern = re.compile(
        rf"{re.escape(MIMIC_BLOCK_BEGIN)}.*?{re.escape(MIMIC_BLOCK_END)}\n?",
        flags=re.DOTALL,
    )
    return pattern.sub("", content).strip() + ("\n" if content.strip() else "")


def _write_mimic_file(path: Path, content: str | None) -> None:
    if content is None:
        path.unlink(missing_ok=True)
    elif path.parent == MIMIC_SYSTEM_CONFIG_DIR:
        write_mimic_system_config(path, content)
    else:
        atomic_write_text(path, content, mode=0o644)


def _mimic_commands(bind_interface: str, action: str, has_config: bool) -> list[list[str]]:
    unit = mimic_unit_name(bind_interface)
    if action == "enable":
        return [["systemctl", "start", unit]]
    if not has_config:
        return [["systemctl", "disable", "--now", unit]]
    commands = []
    if action in {"apply", "start"}:
        commands.extend([["systemctl", "daemon-reload"], ["systemctl", "enable", unit]])
    return [*commands, ["systemctl", "restart", unit]]


def mimic_service_action(payload: dict[str, Any], action: str, dry_run: bool = False) -> dict[str, Any]:
    """同网卡共享一个服务，变更一个实例只重建过滤规则。失败时恢复所有相关文件。"""

    instance = validate_instance_name(payload.get("instance"))
    bind = validate_mimic_interface(str(payload["bind_interface"]))
    active = mimic_instance_path(bind, instance)
    paused = managed_child_path(MIMIC_CONFIG_DIR, bind, f"{instance}.paused")
    system = mimic_system_config_path(bind)
    result = {"changed": False, "instance": instance, "bind_interface": bind, "config_path": str(system)}
    snapshots = {path: _ManagedFile.capture(path) for path in (active, paused, system)}
    before = {path: snapshot.content for path, snapshot in snapshots.items()}
    if dry_run:
        result["dry_run"] = True
    snippet: str | None
    if action == "apply":
        snippet = build_mimic_snippet(payload)
    elif action == "start":
        snippet = before[paused] or before[active]
        if not snippet:
            raise RuntimeError("mimic instance configuration not found")
        if before[paused] is None:
            # 兼容旧版仅停止网卡服务而未暂停片段的节点。
            action = "enable"
    elif action in {"stop", "delete"}:
        if before[active] is None:
            if action == "delete" and before[paused] is not None and not dry_run:
                paused.unlink()
                result["changed"] = True
            return result
        snippet = None
    else:
        raise ValueError("invalid mimic service action")

    rendered = before[system] if action == "enable" else render_mimic_config(bind, instance, snippet) or None
    commands = _mimic_commands(bind, action, bool(rendered))
    if dry_run:
        return {**result, "config": rendered or "", "commands": commands}
    service = _ServiceChange.capture(mimic_unit_name(bind))
    ensure_mimic_layout()
    ensure_managed_directory(active.parent)
    desired = {active: snippet, paused: before[active] if action == "stop" else None, system: rendered}
    try:
        # 先写入恢复所需的片段，再移除原位置。
        for path in ([paused, active, system] if action == "stop" else [active, paused, system]):
            if before[path] != desired[path]:
                snapshots[path].check_current()
                _write_mimic_file(path, desired[path])
                service.record_write(snapshots[path])
        executed = [service.run(command, action in {"stop", "delete"}) for command in commands]
    except Exception as failure:
        _rollback_services("mimic", [service], failure)
        raise
    return {**result, "changed": True, "commands": executed}
