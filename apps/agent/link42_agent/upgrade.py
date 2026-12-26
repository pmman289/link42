from __future__ import annotations

import ast
import gzip
import hashlib
import json
import logging
import os
import re
import shutil
import sys
import subprocess
import tarfile
import tempfile
from pathlib import Path, PurePosixPath
from typing import Any
from urllib import request
from urllib.parse import urlsplit

from link42_common.diagnostics import scrub_text_for_log

from .config import AgentConfig, controller_origin
from .commands import run_bounded_command, subprocess_env
from .controller_http import open_controller_asset
from .system import get_service_manager_name
from .validation import atomic_write_text, ensure_managed_directory, managed_child_path, read_existing_bytes


def _default_source_dir() -> Path:
    """识别安装器的自定义安装目录。普通开发目录不会被当作升级目标。"""

    module = Path(__file__).absolute()
    if module.parts[-5:] == ("src", "apps", "agent", "link42_agent", "upgrade.py"):
        return module.parents[3]
    return Path("/opt/link42-agent/src")


OPENWRT_SOURCE_DIR = Path(os.getenv("LINK42_AGENT_SOURCE_DIR", str(_default_source_dir())))
# 部分 OpenWrt 设备的 /var 是指向 tmpfs 的符号链接。升级文件存到安装目录下，
# 避免放宽受管目录的防链接保护，也能在重启后保留回执。
_DEFAULT_UPGRADE_DIR = (
    OPENWRT_SOURCE_DIR.parent / ".link42-agent-upgrade"
    if Path("/etc/openwrt_release").is_file() else Path("/var/lib/link42/agent")
)
UPGRADE_DIR = Path(os.getenv("LINK42_AGENT_UPGRADE_DIR", str(_DEFAULT_UPGRADE_DIR)))
NEW_BINARY = UPGRADE_DIR / "link42-agent.new"
NEW_SOURCE_ARCHIVE = UPGRADE_DIR / "link42-agent-source.new.tar.gz"
UPGRADE_SCRIPT = UPGRADE_DIR / "upgrade.sh"
STATE_FILE = UPGRADE_DIR / "upgrade-state.json"
DEFAULT_BINARY_PATH = Path("/usr/local/bin/link42-agent")
AGENT_SERVICE_NAME = os.getenv("LINK42_AGENT_SERVICE_NAME", "link42-agent")
# Prevent a malformed controller response (or a corrupted release manifest)
# from filling the agent's filesystem even when the manifest omits ``size``.
MAX_DOWNLOAD_SIZE = 512 * 1024 * 1024
MAX_SOURCE_MEMBERS = 10_000
MAX_SOURCE_BYTES = 64 * 1024 * 1024
UPGRADE_ID = re.compile(r"[0-9a-f]{32}")
RELEASE_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.+-]+)?")
REPORTED_STATES = ("staged", "restarting", "healthy", "rolled_back", "failed")
logger = logging.getLogger("link42.agent.upgrade")


def _validated_identity(payload: dict[str, Any]) -> tuple[str, str | None]:
    version = payload.get("target_version")
    if not isinstance(version, str) or len(version) > 32 or not RELEASE_VERSION.fullmatch(version):
        raise ValueError("invalid agent target version")
    upgrade_id = payload.get("upgrade_id")
    if upgrade_id is not None and (not isinstance(upgrade_id, str) or not UPGRADE_ID.fullmatch(upgrade_id)):
        raise ValueError("invalid agent upgrade ID")
    return version, upgrade_id


def read_upgrade_receipt() -> dict[str, str] | None:
    """读取重启脚本留下的最小回执。历史状态没有任务标识，仍由主控通过版本判断。"""

    try:
        data = json.loads(read_existing_bytes(STATE_FILE, max_bytes=4096).decode("utf-8"))
        if not isinstance(data, dict) or "upgrade_id" not in data:
            return None
        version, upgrade_id = _validated_identity(data)
        status = data.get("status")
        if not upgrade_id or status not in REPORTED_STATES:
            return None
        # 本地文件正文可能包含系统错误、路径等敏感内容，绝不整份上报。
        receipt = {"upgrade_id": upgrade_id, "target_version": version, "status": status}
        if status == "rolled_back":
            receipt["error"] = "Agent 启动未通过健康检查或替换失败，已回退"
        elif status == "failed":
            receipt["error"] = "Agent 升级失败，请检查节点服务日志"
        return receipt
    except FileNotFoundError:
        return None
    except (OSError, ValueError, RecursionError) as exc:
        logger.debug("忽略不可读取的 Agent 升级回执 error_type=%s", type(exc).__name__)
        return None


def _validate_upgrade_paths(source_dir: Path | None) -> None:
    """升级文件目录必须独立，源码回滚只操作能够确认的安装目录。"""

    if not UPGRADE_DIR.is_absolute() or UPGRADE_DIR.parent == UPGRADE_DIR or ".." in UPGRADE_DIR.parts:
        raise ValueError("invalid agent upgrade directory")
    if source_dir is None:
        return
    if (
        not source_dir.is_absolute() or ".." in source_dir.parts or source_dir.parent == source_dir
        or source_dir.name in {".link42-agent-src.new", ".link42-agent-src.bak"}
        or source_dir.is_symlink()
        or not (source_dir / "apps/agent/link42_agent/main.py").is_file()
        or not (source_dir / "packages/link42_common/version.py").is_file()
    ):
        raise RuntimeError("current agent source directory is missing or invalid")
    for directory in (source_dir, source_dir.parent / ".link42-agent-src.new", source_dir.parent / ".link42-agent-src.bak"):
        if UPGRADE_DIR.is_relative_to(directory) or directory.is_relative_to(UPGRADE_DIR):
            raise ValueError("agent upgrade directory overlaps source directory")
    ensure_managed_directory(source_dir.parent)


def _local_binary_path(payload: dict[str, Any], *, dry_run: bool) -> Path:
    """协议 1 的旧安装路径只作兼容标识。实际替换目标只能来自本机安装配置。"""

    if payload.get("install_path") not in (None, str(DEFAULT_BINARY_PATH)):
        raise ValueError("unsupported agent install path")
    path = Path(os.environ.get("LINK42_AGENT_BIN", str(DEFAULT_BINARY_PATH)))
    if (not path.is_absolute() or path.parent == path or ".." in path.parts
            or any(ord(char) < 32 for char in str(path)) or path.is_relative_to(UPGRADE_DIR)):
        raise ValueError("invalid local agent binary path")
    managed_child_path(path.parent, path.name)
    if not dry_run and not path.is_file():
        raise RuntimeError("current agent binary is missing or invalid")
    if getattr(sys, "frozen", False) and not dry_run and not os.path.samefile(sys.executable, path):
        raise RuntimeError("configured agent binary does not match the running executable")
    return path


def _require_upgrade_scheduler(service_manager: str) -> None:
    if service_manager == "systemd":
        if not shutil.which("systemd-run"):
            # setsid 不会脱离原服务的 cgroup，停止旧 Agent 时会连同升级进程一起终止。
            raise RuntimeError("节点缺少 systemd-run，无法独立调度升级，请改用主控提供的手动覆盖安装命令")
    elif service_manager != "openwrt-uci":
        raise RuntimeError("agent self upgrade requires systemd or OpenWrt procd")


def self_upgrade(payload: dict[str, Any], config: AgentConfig, dry_run: bool = False) -> dict[str, Any]:
    """按当前服务后端暂存二进制或源码包，并安排后台原子升级。"""

    service_manager = get_service_manager_name()
    download_url = str(payload["download_url"])
    ensure_controller_url(download_url, config.server_url)
    target_version, upgrade_id = _validated_identity(payload)
    download = urlsplit(download_url)
    if (
        download.path != f"/api/agent/releases/{target_version}/download"
        or not re.fullmatch(r"platform=[A-Za-z0-9_.-]{1,128}", download.query)
    ):
        raise ValueError("invalid agent release download path")
    expected_sha256 = str(payload["sha256"]).lower()
    if not re.fullmatch(r"[0-9a-f]{64}", expected_sha256):
        raise ValueError("invalid agent upgrade checksum")
    if payload.get("binary_args", ["--version"]) != ["--version"]:
        raise ValueError("only the fixed --version check is supported")
    upgrade_mode = str(payload.get("upgrade_mode") or "binary")
    source_dir = OPENWRT_SOURCE_DIR
    service_name = AGENT_SERVICE_NAME
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", service_name):
        raise ValueError("unsupported agent service name")
    if service_manager == "systemd" and upgrade_mode != "binary":
        raise ValueError("systemd agent upgrade requires binary asset")
    if service_manager == "openwrt-uci" and upgrade_mode != "source":
        raise ValueError("OpenWrt agent upgrade requires source asset")
    _require_upgrade_scheduler(service_manager)
    if upgrade_mode == "binary":
        install_path = _local_binary_path(payload, dry_run=dry_run)
    if dry_run:
        return {
            "status": "staged",
            "dry_run": True,
            "target_version": target_version,
            "upgrade_mode": upgrade_mode,
        }

    _validate_upgrade_paths(source_dir if upgrade_mode == "source" else None)
    ensure_managed_directory(UPGRADE_DIR)
    target = NEW_SOURCE_ARCHIVE if upgrade_mode == "source" else NEW_BINARY
    staged_source = source_dir.parent / ".link42-agent-src.new"
    state_context = {"target_version": target_version, "upgrade_mode": upgrade_mode}
    if upgrade_id:
        state_context["upgrade_id"] = upgrade_id
    source_ready = False
    try:
        write_state({"status": "downloading", **state_context})
        download_file(config, download_url, target, expected_size=payload.get("size"))
        actual_sha256 = sha256_file(target)
        if actual_sha256 != expected_sha256:
            raise RuntimeError("agent upgrade sha256 mismatch")
        write_state({"status": "verified", **state_context})
        if upgrade_mode == "source":
            extract_source_archive(target, staged_source, target_version)
            source_ready = True
            write_openwrt_upgrade_script(service_name, source_dir, staged_source, target_version, upgrade_id=upgrade_id)
        else:
            # 下载物在校验通过前只允许当前用户读写，不能作为程序执行。
            target.chmod(0o700)
            verify_binary_version(target, target_version, ["--version"])
            write_systemd_upgrade_script(service_name, install_path, target_version=target_version, upgrade_id=upgrade_id)
        # 调度之后只能由升级脚本写状态，否则旧进程可能覆盖较新的重启回执。
        write_state({"status": "staged", **state_context})
        schedule_upgrade_script(service_manager)
    except Exception as exc:
        if source_ready and staged_source.exists():
            try:
                shutil.rmtree(staged_source)
            except OSError as cleanup_error:
                logger.error("清理暂存升级目录失败 error=%s", scrub_text_for_log(cleanup_error))
        write_state({"status": "failed", "error": scrub_text_for_log(exc), **state_context})
        raise
    return {
        "status": "staged",
        "target_version": target_version,
        "sha256": actual_sha256,
        "upgrade_mode": upgrade_mode,
        "upgrade_script": str(UPGRADE_SCRIPT),
    }


def ensure_controller_url(download_url: str, server_url: str) -> None:
    """限制升级包只能从当前主控下载。"""

    try:
        download = urlsplit(download_url)
        origin = controller_origin(f"{download.scheme}://{download.netloc}")
        server = controller_origin(server_url)
        if (
            origin.casefold() != server.casefold()
            or "#" in download_url or "\\" in download_url
            or any(ord(char) < 0x21 or ord(char) == 0x7F for char in download_url)
        ):
            raise ValueError("invalid agent release origin")
    except ValueError as exc:
        raise ValueError("agent upgrade download url must belong to the configured controller") from exc


def download_file(
    config: AgentConfig,
    url: str,
    target: Path,
    expected_size: int | None = None,
) -> None:
    """从当前主控下载升级资产，并以临时文件原子落盘。"""

    ensure_controller_url(url, config.server_url)
    if expected_size is not None:
        if isinstance(expected_size, bool) or not isinstance(expected_size, int) or expected_size < 0:
            raise ValueError("agent upgrade asset size must be a non-negative integer")
        if expected_size > MAX_DOWNLOAD_SIZE:
            raise ValueError("agent upgrade asset exceeds maximum download size")

    ensure_managed_directory(target.parent)
    temporary_path: Path | None = None
    http_request = request.Request(url)
    try:
        with open_controller_asset(http_request, timeout=120) as response:
            content_length = response.headers.get("Content-Length")
            advertised_size = None
            if content_length is not None:
                try:
                    advertised_size = int(content_length)
                except ValueError as exc:
                    raise RuntimeError("invalid agent upgrade Content-Length") from exc
                if advertised_size < 0 or advertised_size > MAX_DOWNLOAD_SIZE:
                    raise RuntimeError("agent upgrade response exceeds maximum download size")
                if expected_size is not None and advertised_size != expected_size:
                    raise RuntimeError("agent upgrade response size mismatch")

            with tempfile.NamedTemporaryFile(
                mode="wb",
                prefix=f".{target.name}.",
                suffix=".tmp",
                dir=target.parent,
                delete=False,
            ) as handle:
                temporary_path = Path(handle.name)
                downloaded_size = 0
                while True:
                    chunk = response.read(1024 * 1024)
                    if not chunk:
                        break
                    downloaded_size += len(chunk)
                    maximum_size = expected_size if expected_size is not None else MAX_DOWNLOAD_SIZE
                    if downloaded_size > maximum_size:
                        raise RuntimeError("agent upgrade download exceeds expected size")
                    handle.write(chunk)
                if expected_size is not None and downloaded_size != expected_size:
                    raise RuntimeError("agent upgrade download size mismatch")
                if advertised_size is not None and downloaded_size != advertised_size:
                    raise RuntimeError("agent upgrade Content-Length mismatch")
                handle.flush()
                os.fsync(handle.fileno())
        os.chmod(temporary_path, 0o600)
        os.replace(temporary_path, target)
        temporary_path = None
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def sha256_file(path: Path) -> str:
    """计算文件的 sha256 摘要。"""

    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_binary_version(path: Path, target_version: str, args: list[Any]) -> None:
    """执行下载后的 Agent 二进制，确认其版本符合目标版本。"""

    if args != ["--version"]:
        raise ValueError("only the fixed --version check is supported")
    command = [str(path), "--version"]
    try:
        result = run_bounded_command(command, timeout=15, output_limit=64 * 1024)
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError("downloaded agent version command failed") from exc
    if result.returncode != 0:
        raise RuntimeError(f"downloaded agent version command failed: {scrub_text_for_log(result.stderr)}")
    stdout = result.stdout
    stderr = result.stderr
    output = f"{stdout}\n{stderr}".strip()
    if result.truncated or output != target_version:
        raise RuntimeError("downloaded agent version mismatch")


def write_state(data: dict[str, Any]) -> None:
    """写入自升级状态文件，供主控或用户排查升级进度。"""

    ensure_managed_directory(UPGRADE_DIR)
    atomic_write_text(STATE_FILE, json.dumps(data, ensure_ascii=False) + "\n")


def _script_state_writer(mode: str, version: str | None, upgrade_id: str | None) -> str:
    """两个服务后端用同样的原子状态格式。printf 的参数只由本地脚本提供。"""

    data = {"status": "%s", "error": "%s", "upgrade_mode": mode}
    if version is not None:
        _validated_identity({"target_version": version, "upgrade_id": upgrade_id})
        data["target_version"] = version
        if upgrade_id:
            data["upgrade_id"] = upgrade_id
    state_format = shell_quote(json.dumps(data, separators=(",", ":")) + "\\n")
    return f"""write_state() {{
  (umask 077; set -C; printf {state_format} "$1" "${{2:-}}" > "$STATE_FILE.tmp.$$") &&
    mv -f "$STATE_FILE.tmp.$$" "$STATE_FILE"
}}"""


def write_systemd_upgrade_script(
    service_name: str, install_path: Path, *, target_version: str | None = None, upgrade_id: str | None = None,
) -> None:
    """生成负责停服务、替换二进制和失败回滚的升级脚本。"""

    backup_path = UPGRADE_DIR / "link42-agent.bak"
    script = f"""#!/bin/sh
set -eu
SERVICE_NAME={shell_quote(service_name)}
INSTALL_PATH={shell_quote(str(install_path))}
STATE_DIR={shell_quote(str(UPGRADE_DIR))}
NEW_BIN={shell_quote(str(NEW_BINARY))}
BACKUP_BIN={shell_quote(str(backup_path))}
STATE_FILE={shell_quote(str(STATE_FILE))}
TEMP_BIN=""
BACKUP_TMP=""
SERVICE_STOPPED=0
REPLACED=0

{_script_state_writer("binary", target_version, upgrade_id)}

rollback() {{
  trap - 0 HUP INT TERM
  if [ "$REPLACED" = 1 ]; then
    systemctl stop "$SERVICE_NAME" >/dev/null 2>&1 || true
    if ! install -m 0755 "$BACKUP_BIN" "$TEMP_BIN" || ! mv -f "$TEMP_BIN" "$INSTALL_PATH"; then
      write_state failed 'binary rollback failed' || true
      rm -f "$TEMP_BIN"
      exit 1
    fi
  fi
  if [ -n "$TEMP_BIN" ]; then rm -f "$TEMP_BIN"; fi
  if [ -n "$BACKUP_TMP" ]; then rm -f "$BACKUP_TMP"; fi
  if [ "$SERVICE_STOPPED" = 1 ]; then
    if ! systemctl start "$SERVICE_NAME"; then
      write_state failed 'service rollback failed' || true
      exit 1
    fi
  fi
  write_state rolled_back || true
  exit 1
}}
trap rollback 0 HUP INT TERM

# Recheck the target when the detached installer takes over.
[ -f "$INSTALL_PATH" ] && [ ! -L "$INSTALL_PATH" ] || exit 1
[ -f "$NEW_BIN" ] && [ ! -L "$NEW_BIN" ] || exit 1
[ ! -L "$BACKUP_BIN" ] && [ ! -d "$BACKUP_BIN" ] || exit 1
TEMP_BIN=$(mktemp "$INSTALL_PATH.upgrade.XXXXXX")
BACKUP_TMP=$(mktemp "$BACKUP_BIN.XXXXXX")
install -m 0755 "$INSTALL_PATH" "$BACKUP_TMP"
mv -f "$BACKUP_TMP" "$BACKUP_BIN"
install -m 0755 "$NEW_BIN" "$TEMP_BIN"
write_state restarting
SERVICE_STOPPED=1
systemctl stop "$SERVICE_NAME"
REPLACED=1
mv -f "$TEMP_BIN" "$INSTALL_PATH"

if systemctl start "$SERVICE_NAME"; then
  sleep 5
  if systemctl is-active --quiet "$SERVICE_NAME"; then
    write_state healthy
    trap - 0 HUP INT TERM
    exit 0
  fi
fi

exit 1
"""
    atomic_write_text(UPGRADE_SCRIPT, script, mode=0o700)


class _ArchiveReader(gzip.GzipFile):
    """在 tarfile 解析 PAX 元数据前限制解压总量，兼容 Python 3.9 流式接口。"""

    def __init__(self, path: Path) -> None:
        super().__init__(filename=path, mode="rb")
        # 总量包含每个 tar 条目的头部、填充和扩展字段。
        self.remaining = MAX_SOURCE_BYTES + 16 * 1024 * 1024

    def read(self, size: int | None = -1) -> bytes:
        limit = self.remaining + 1
        chunk = super().read(limit if size is None or size < 0 else min(size, limit))
        self.remaining -= len(chunk)
        if self.remaining < 0:
            raise RuntimeError("agent source archive exceeds safety limits")
        return chunk


def _extract_members(archive_path: Path, destination: Path) -> None:
    seen_members: set[str] = set()
    total = 0
    with _ArchiveReader(archive_path) as stream, tarfile.open(fileobj=stream, mode="r|") as archive:
        for count, member in enumerate(archive, start=1):
            total += member.size
            if member.size < 0 or count > MAX_SOURCE_MEMBERS or total > MAX_SOURCE_BYTES:
                raise RuntimeError("agent source archive exceeds safety limits")
            path = PurePosixPath(member.name)
            if (
                path.is_absolute()
                or ".." in path.parts
                or not path.parts
                or len(path.parts) > 32
                or len(member.name) > 512
                or "\\" in member.name
                or member.sparse is not None
                or (member.isdir() and member.size != 0)
                or member.issym()
                or member.islnk()
                or not (member.isdir() or member.isfile())
            ):
                raise RuntimeError(f"unsafe agent source archive member: {member.name}")
            normalized_name = "/".join(path.parts)
            if normalized_name in seen_members:
                raise RuntimeError(f"duplicate agent source archive member: {member.name}")
            seen_members.add(normalized_name)
            target = destination.joinpath(*path.parts)
            try:
                target.resolve(strict=False).relative_to(destination)
            except ValueError as exc:
                raise RuntimeError(f"unsafe agent source archive member: {member.name}") from exc
            if member.isdir():
                ensure_managed_directory(target, mode=0o755)
                target.chmod(0o755)
                continue
            ensure_managed_directory(target.parent, mode=0o755)
            source = archive.extractfile(member)
            if source is None:
                raise RuntimeError(f"cannot read agent source archive member: {member.name}")
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            try:
                descriptor = os.open(target, flags, 0o755 if member.mode & 0o111 else 0o644)
            except OSError as exc:
                raise RuntimeError(f"cannot create agent source archive member: {member.name}") from exc
            with source, os.fdopen(descriptor, "wb") as output:
                shutil.copyfileobj(source, output)


def extract_source_archive(archive_path: Path, destination: Path, target_version: str) -> None:
    """在同目录临时树中流式解压。版本或结构不符时保留原有暂存版本。"""

    ensure_managed_directory(destination.parent)
    if destination.is_symlink():
        raise ValueError("staged agent source must not be a symbolic link")
    with tempfile.TemporaryDirectory(prefix=".link42-stage-", dir=destination.parent) as tmp:
        staged = Path(tmp).resolve()
        _extract_members(archive_path, staged)
        version_file = staged / "packages/link42_common/version.py"
        if not version_file.is_file():
            raise RuntimeError("agent source archive is missing version metadata")
        if not (staged / "apps/agent/link42_agent/main.py").is_file():
            raise RuntimeError("agent source archive is missing its entry point")
        # 只读语法树中的模块级常量，不导入下载的模块，也不把注释当成版本。
        source = read_existing_bytes(version_file, max_bytes=64 * 1024).decode("utf-8")
        assignments = [
            node for node in ast.parse(source).body if isinstance(node, ast.Assign)
            and any(isinstance(name, ast.Name) and name.id == "AGENT_VERSION" for name in node.targets)
        ]
        if (
            len(assignments) != 1
            or not isinstance(assignments[0].value, ast.Constant)
            or assignments[0].value.value != target_version
        ):
            raise RuntimeError("downloaded agent source version mismatch")
        if destination.exists():
            shutil.rmtree(destination)
        staged.replace(destination)


def write_openwrt_upgrade_script(
    service_name: str,
    source_dir: Path,
    staged_source: Path,
    target_version: str,
    *,
    upgrade_id: str | None = None,
) -> None:
    """生成 OpenWrt procd 源码替换、健康检查和失败回滚脚本。"""

    backup_source = source_dir.parent / ".link42-agent-src.bak"
    service_path = Path("/etc/init.d") / service_name
    script = f"""#!/bin/sh
set -eu
SERVICE={shell_quote(str(service_path))}
SOURCE_DIR={shell_quote(str(source_dir))}
NEW_SOURCE={shell_quote(str(staged_source))}
BACKUP_SOURCE={shell_quote(str(backup_source))}
STATE_FILE={shell_quote(str(STATE_FILE))}
TARGET_VERSION={shell_quote(target_version)}
SERVICE_STOPPED=0

{_script_state_writer("source", target_version, upgrade_id)}

rollback_failed() {{
  write_state failed "$1" || true
  exit 1
}}

rollback() {{
  trap - 0
  trap '' HUP INT TERM
  if [ "$SERVICE_STOPPED" = 1 ]; then
    # A signal can arrive after either rename, before the next shell command.
    # The old backup was removed before stopping the service. A fresh backup
    # proves the first rename succeeded, even if mv returned an error.
    if [ -e "$BACKUP_SOURCE" ] || [ -L "$BACKUP_SOURCE" ]; then
      [ -d "$BACKUP_SOURCE" ] && [ ! -L "$BACKUP_SOURCE" ] || rollback_failed 'invalid source backup'
      if [ -e "$SOURCE_DIR" ] || [ -L "$SOURCE_DIR" ]; then
        [ -d "$SOURCE_DIR" ] && [ ! -L "$SOURCE_DIR" ] || rollback_failed 'invalid source directory'
        [ ! -e "$NEW_SOURCE" ] && [ ! -L "$NEW_SOURCE" ] || rollback_failed 'ambiguous source layout'
        if ! "$SERVICE" stop >/dev/null 2>&1 && "$SERVICE" status >/dev/null 2>&1; then
          rollback_failed 'cannot stop replacement service'
        fi
        mv "$SOURCE_DIR" "$NEW_SOURCE" || rollback_failed 'cannot move replacement source'
      fi
      mv "$BACKUP_SOURCE" "$SOURCE_DIR" || rollback_failed 'cannot restore source backup'
    fi
    [ -d "$SOURCE_DIR" ] && [ ! -L "$SOURCE_DIR" ] || rollback_failed 'source directory missing'
    "$SERVICE" start >/dev/null 2>&1 || rollback_failed 'service rollback failed'
  fi
  write_state rolled_back || true
  exit 1
}}
trap rollback 0 HUP INT TERM

[ -d "$SOURCE_DIR" ] && [ ! -L "$SOURCE_DIR" ] || exit 1
[ -d "$NEW_SOURCE" ] && [ ! -L "$NEW_SOURCE" ] || exit 1
[ ! -L "$BACKUP_SOURCE" ] || exit 1
rm -rf "$BACKUP_SOURCE"
write_state restarting
SERVICE_STOPPED=1
"$SERVICE" stop >/dev/null 2>&1
mv "$SOURCE_DIR" "$BACKUP_SOURCE"
mv "$NEW_SOURCE" "$SOURCE_DIR"

if "$SERVICE" start >/dev/null 2>&1; then
  sleep 5
  if "$SERVICE" status >/dev/null 2>&1; then
    write_state healthy
    trap - 0 HUP INT TERM
    exit 0
  fi
fi

exit 1
"""
    atomic_write_text(UPGRADE_SCRIPT, script, mode=0o700)


def schedule_upgrade_script(service_manager: str) -> None:
    """让后台进程替换当前正在运行的 Agent。"""

    _require_upgrade_scheduler(service_manager)
    if service_manager == "systemd":
        subprocess.run(
            ["systemd-run", "--unit=link42-agent-upgrade", "--on-active=1", str(UPGRADE_SCRIPT)],
            check=True,
            timeout=15,
            env=subprocess_env(),
        )
        return
    subprocess.Popen(  # noqa: S603
        ["sh", "-c", f"sleep 2; exec sh {shell_quote(str(UPGRADE_SCRIPT))}"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        stdin=subprocess.DEVNULL,
        env=subprocess_env(),
        start_new_session=True,
    )


def shell_quote(value: str) -> str:
    """为生成 shell 脚本时的单引号参数做安全转义。"""

    return "'" + value.replace("'", "'\\''") + "'"
