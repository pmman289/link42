from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
import hashlib
import os
import shutil
import secrets
import stat as stat_module
import tempfile
from pathlib import Path
from typing import Any

from link42_common.agent_protocol import bounded_list_result
from link42_common.time import utc_now

from ..system import run_command
from ..validation import atomic_write_bytes, ensure_managed_directory, read_existing_bytes
from .base import AgentNodePlugin, AgentPluginContext


BIRD_ROOT = Path("/etc/bird")
BIRD_LEGACY_MAIN = Path("/etc/bird.conf")
BIRD_DEFAULT_MAIN = BIRD_ROOT / "bird.conf"
BIRD_BACKUP_DIR = Path("/var/lib/link42/backups/bird")
BIRD_OPENWRT_BACKUP_DIR = Path("/etc/link42/backups/bird")
BIRD_MAX_FILE_BYTES = 512 * 1024


def write_existing_file(
    path: Path,
    content: bytes,
    *,
    expected_sha256: str,
    restore_times: os.stat_result | None = None,
) -> None:
    """同目录预写并保留原属主和权限，发布前再次核对文件，避免原地截断。"""

    metadata = path.lstat()
    if not stat_module.S_ISREG(metadata.st_mode):
        raise ValueError("BIRD resource must be a regular file")
    descriptor, name = tempfile.mkstemp(prefix=".link42-bird-", suffix=".tmp", dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(descriptor, "wb") as output:
            output.write(content)
            output.flush()
            owner = os.fstat(output.fileno())
            if (owner.st_uid, owner.st_gid) != (metadata.st_uid, metadata.st_gid):
                os.fchown(output.fileno(), metadata.st_uid, metadata.st_gid)
            shutil.copystat(path, temporary, follow_symlinks=False)
            if restore_times:
                os.utime(temporary, ns=(restore_times.st_atime_ns, restore_times.st_mtime_ns))
            else:
                os.utime(temporary)
            os.fsync(output.fileno())
        if file_sha256(path) != expected_sha256:
            raise ValueError(f"BIRD resource changed on node: {path}")
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


class BirdAgentPlugin(AgentNodePlugin):
    """在节点本机编辑、校验并应用 BIRD 配置文件的插件。"""

    type = "bird"
    capabilities = [
        "node_plugin",
        "node_plugin.bird",
        "node_plugin.bird.list",
        "node_plugin.bird.read",
        "node_plugin.bird.validate",
        "node_plugin.bird.apply",
        "node_plugin.bird.apply_many",
        "node_plugin.bird.status",
    ]
    actions = {"list", "read", "validate", "apply", "apply_many", "status"}

    def detect(self, context: AgentPluginContext) -> dict[str, Any]:
        """检测 BIRD 和 birdc 命令是否存在。"""

        return bird_detect()

    def execute(self, action: str, payload: dict[str, Any], context: AgentPluginContext) -> dict[str, Any]:
        """根据 action 执行 BIRD 配置列表、读取、校验或应用。"""

        if action == "list":
            return list_bird_resources()
        if action == "read":
            return read_bird_resource(str(payload.get("resource_key") or ""))
        if action == "validate":
            return validate_bird_resource(
                str(payload.get("resource_key") or ""),
                _require_content(payload),
                dry_run=context.config.dry_run,
            )
        if action in {"apply", "apply_many"}:
            # 仅以本机平台检测为准。未安装 WireGuard 的 OpenWrt 可能没有 UCI 后端。
            openwrt = context.platform.get("is_openwrt") is True or context.platform.get("distro_id") == "openwrt"
            reload = payload.get("reload", True)
            if action == "apply":
                return apply_bird_resource(
                    str(payload.get("resource_key") or ""),
                    _require_content(payload),
                    str(payload.get("base_sha256") or "") or None,
                    reload=reload,
                    dry_run=context.config.dry_run,
                    openwrt=openwrt,
                )
            files = payload.get("files")
            return apply_bird_resources(
                files if isinstance(files, list) else [],
                reload=reload,
                dry_run=context.config.dry_run,
                openwrt=openwrt,
            )
        if action == "status":
            return bird_status()
        raise ValueError(f"unsupported bird action: {action}")


def _require_content(item: dict[str, Any]) -> str:
    """空字符串是显式清空，缺字段和非文本不能当作清空指令。"""

    content = item.get("content")
    if not isinstance(content, str):
        raise ValueError("BIRD resource content must be a string")
    return content


def bird_roots() -> list[Path]:
    """返回 Link42 允许浏览和编辑的 BIRD 配置根路径。"""

    return [BIRD_LEGACY_MAIN, BIRD_ROOT]


def default_main_config() -> Path | None:
    """按常见发行版路径选择默认 BIRD 主配置文件。"""

    if BIRD_DEFAULT_MAIN.exists():
        return BIRD_DEFAULT_MAIN
    if BIRD_LEGACY_MAIN.exists():
        return BIRD_LEGACY_MAIN
    return BIRD_DEFAULT_MAIN if BIRD_ROOT.exists() else None


def bird_detect() -> dict[str, Any]:
    """返回节点上的 BIRD 插件可用性和配置根信息。"""

    bird_binary = shutil.which("bird")
    return {
        "plugin_type": "bird",
        "available": bool(bird_binary),
        "bird_binary": bird_binary,
        "birdc_binary": shutil.which("birdc"),
        "main_config": str(default_main_config()) if default_main_config() else None,
        "roots": [str(path) for path in bird_roots() if path.exists()],
    }


def resolve_bird_resource(resource_key: str) -> Path:
    """校验并解析前端传入的 BIRD 配置资源路径。"""

    if not resource_key:
        raise ValueError("resource_key is required")
    path = Path(resource_key)
    if not path.is_absolute():
        raise ValueError("resource_key must be an absolute path")
    root = BIRD_ROOT.resolve()
    # /etc/bird.conf is a supported legacy location, and some distributions
    # make it a symlink into /etc/bird.  Do not let an arbitrary symlink at
    # that location turn the legacy exception into access to /etc/shadow or
    # another unrelated file.
    if path == BIRD_LEGACY_MAIN:
        resolved = path.resolve()
        if path.is_symlink() and resolved != root and root not in resolved.parents:
            raise ValueError("legacy BIRD resource must resolve inside BIRD configuration roots")
        return resolved
    resolved = path.resolve()
    if resolved == root or root not in resolved.parents:
        raise ValueError("resource is outside BIRD configuration roots")
    if not is_bird_config_file(resolved):
        raise ValueError("resource is not a BIRD configuration file")
    return resolved


def is_bird_config_file(path: Path) -> bool:
    """判断路径是否属于可编辑的 BIRD 配置文件。"""

    try:
        resolved = path.resolve()
    except FileNotFoundError:
        resolved = path
    if path == BIRD_LEGACY_MAIN:
        return True
    if resolved == BIRD_DEFAULT_MAIN.resolve():
        return True
    return resolved.suffix == ".conf"


def _read_config(path: Path) -> bytes:
    """读取单份有界快照，防止检查大小后文件增长。"""

    ensure_bird_file_size(path)
    content = read_existing_bytes(path)
    if len(content) > BIRD_MAX_FILE_BYTES:
        raise ValueError("BIRD config file is too large")
    return content


def file_sha256(path: Path) -> str:
    """计算配置文件当前 sha256，用于并发修改检测。"""

    return hashlib.sha256(_read_config(path)).hexdigest()


def read_text_limited(path: Path) -> str:
    """仅接受能按原始字节回写的 UTF-8 文本。"""

    return _read_config(path).decode("utf-8")


def ensure_bird_file_size(path: Path) -> None:
    """限制需要完整读入内存的 BIRD 文件大小。"""

    metadata = path.stat()
    if not stat_module.S_ISREG(metadata.st_mode):
        raise ValueError("BIRD resource must be a regular file")
    if metadata.st_size > BIRD_MAX_FILE_BYTES:
        raise ValueError("BIRD config file is too large")


def bird_resource(path: Path, content: bytes | None = None) -> dict[str, Any]:
    """把单个 BIRD 配置文件转换为前端文件树需要的资源描述。"""

    stat = path.stat()
    if content is None:
        content = _read_config(path)
    return {
        "resource_key": str(path),
        "path": str(path),
        "name": path.name,
        "size": len(content),
        "sha256": hashlib.sha256(content).hexdigest(),
        "mtime": datetime.fromtimestamp(stat.st_mtime).isoformat(),
        "editable": path.is_file(),
        "is_main": default_main_config() == path,
    }


def list_bird_resources() -> dict[str, Any]:
    """优先列出主配置，异常或过大的文件不影响其余可编辑文件。"""

    main = default_main_config()
    return bounded_list_result(
        "files", _bird_resources(main),
        metadata={
            "plugin_type": "bird",
            "main_config": str(main) if main else None,
            "roots": [str(path) for path in bird_roots() if path.exists()],
        },
    )


def _bird_resources(main: Path | None) -> Iterator[dict[str, Any] | None]:
    """只发布读取接口也接受的规范路径。"""

    seen: set[Path] = set()
    roots = ([main] if main and main.is_file() else []) + bird_roots()
    for root in roots:
        try:
            entries = [root] if root.is_file() else sorted(root.rglob("*.conf"))
        except OSError:
            yield None
            continue
        for path in entries:
            try:
                if not path.is_file():
                    continue
                resolved = resolve_bird_resource(str(path))
                if resolved in seen:
                    continue
                seen.add(resolved)
                if len(str(resolved)) > 500 or resolve_bird_resource(str(resolved)) != resolved:
                    yield None
                    continue
                yield bird_resource(resolved)
            except (OSError, ValueError, RuntimeError):
                yield None


def read_bird_resource(resource_key: str) -> dict[str, Any]:
    """读取单个 BIRD 配置文件内容和元数据。"""

    path = resolve_bird_resource(resource_key)
    if not path.is_file():
        raise ValueError("BIRD resource is not a file")
    content = _read_config(path)
    return {
        **bird_resource(path, content),
        "content": content.decode("utf-8"),
    }


def run_bird_config_check(main_config: Path | None = None) -> dict[str, Any]:
    """调用 bird -p 校验当前主配置和 include 文件。"""

    main = main_config or default_main_config()
    if main is None:
        raise ValueError("BIRD main config was not found")
    return run_command(["bird", "-p", "-c", str(main)], allow_failure=True)


def run_bird_configure() -> dict[str, Any]:
    """调用 birdc configure 让运行中的 BIRD 重新加载配置。"""

    if not shutil.which("birdc"):
        return {
            "command": ["birdc", "configure"],
            "returncode": 127,
            "stdout": "",
            "stderr": "birdc was not found",
        }
    return run_command(["birdc", "configure"], allow_failure=True)


def validate_bird_resource(resource_key: str, content: str, dry_run: bool = False) -> dict[str, Any]:
    """临时写入指定文件内容并校验完整 BIRD 配置，随后恢复原文件元数据。"""

    path = resolve_bird_resource(resource_key)
    if len(content.encode("utf-8")) > BIRD_MAX_FILE_BYTES:
        raise ValueError("BIRD config content is too large")
    if dry_run:
        return {"valid": True, "dry_run": True, "resource_key": str(path)}
    if not path.exists():
        raise ValueError("BIRD resource does not exist")
    ensure_bird_file_size(path)
    original_stat = path.stat()
    original = _read_config(path)
    proposed = content.encode("utf-8")
    if original != proposed:
        write_existing_file(path, proposed, expected_sha256=hashlib.sha256(original).hexdigest())
    try:
        result = run_bird_config_check()
    finally:
        if original != proposed:
            write_existing_file(
                path, original, expected_sha256=hashlib.sha256(proposed).hexdigest(), restore_times=original_stat,
            )
    return {
        "valid": result["returncode"] == 0,
        "resource_key": str(path),
        "check": result,
    }


def bird_backup_path(path: Path, *, openwrt: bool = False) -> Path:
    """OpenWrt 的 /var 通常指向易失的 /tmp，改在持久的 /etc 下保存。"""

    directory = BIRD_OPENWRT_BACKUP_DIR if openwrt else BIRD_BACKUP_DIR
    ensure_managed_directory(directory, mode=0o700)
    os.chmod(directory, 0o700)
    stamp = utc_now().strftime("%Y%m%d%H%M%S%f")
    safe_name = path.name[:40]
    return directory / f"{safe_name}.{stamp}.{secrets.token_hex(8)}.bak"


@dataclass(frozen=True)
class BirdChange:
    path: Path
    content: bytes
    base_sha256: str
    metadata: os.stat_result

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.content).hexdigest()


def _prepare_changes(files: list[Any]) -> list[BirdChange]:
    """先检查整个批次，避免把缺失、重复或已有冲突的文件混入保存流程。"""

    if not files:
        raise ValueError("BIRD resources are required")
    changes = []
    seen: set[Path] = set()
    for item in files:
        if not isinstance(item, dict):
            raise ValueError("BIRD resource entry must be an object")
        path = resolve_bird_resource(str(item.get("resource_key") or ""))
        if path in seen:
            raise ValueError(f"duplicate BIRD resource: {path}")
        seen.add(path)
        if not path.is_file():
            raise ValueError(f"BIRD resource does not exist: {path}")
        metadata = path.stat()
        current_sha = file_sha256(path)
        if item.get("base_sha256") and current_sha != item["base_sha256"]:
            raise ValueError(f"BIRD resource changed on node: {path}")
        encoded = _require_content(item).encode("utf-8")
        if len(encoded) > BIRD_MAX_FILE_BYTES:
            raise ValueError("BIRD config content is too large")
        changes.append(BirdChange(path, encoded, current_sha, metadata))
    return changes


def _restore_changes(written: list[BirdChange], backups: dict[Path, Path]) -> None:
    """只恢复本次写入的版本。单个文件回滚失败时，仍然尝试其余文件。"""

    failures = []
    for change in reversed(written):
        backup = backups[change.path]
        try:
            original = _read_config(backup)
            if hashlib.sha256(original).hexdigest() != change.base_sha256:
                raise ValueError("BIRD backup contents changed")
            write_existing_file(change.path, original, expected_sha256=change.sha256, restore_times=change.metadata)
        except (OSError, ValueError, RuntimeError) as exc:
            failures.append(f"{change.path} ({exc}, backup={backup})")
    if failures:
        raise RuntimeError("BIRD rollback incomplete: " + ", ".join(failures))


def apply_bird_resources(
    files: list[Any], *, reload: bool, dry_run: bool, openwrt: bool = False,
) -> dict[str, Any]:
    """全部备份完成后逐个原子替换，整体校验、重载或写入失败时恢复已写文件。"""

    if not isinstance(reload, bool):
        raise ValueError("reload must be a boolean")
    changes = _prepare_changes(files)
    if dry_run:
        return {
            "applied": False,
            "dry_run": True,
            "files": [{"resource_key": str(item.path), "sha256": item.base_sha256} for item in changes],
        }

    backups: dict[Path, Path] = {}
    for item in changes:
        original = _read_config(item.path)
        if hashlib.sha256(original).hexdigest() != item.base_sha256:
            raise ValueError(f"BIRD resource changed on node: {item.path}")
        backup = bird_backup_path(item.path, openwrt=openwrt)
        atomic_write_bytes(backup, original, mode=0o600)
        backups[item.path] = backup

    written: list[BirdChange] = []
    applied = False
    try:
        for item in changes:
            if item.sha256 != item.base_sha256:
                write_existing_file(item.path, item.content, expected_sha256=item.base_sha256)
                written.append(item)
        check = run_bird_config_check()
        valid = check["returncode"] == 0
        reload_result = None
        if valid:
            for item in changes:
                if file_sha256(item.path) != item.sha256:
                    raise ValueError(f"BIRD resource changed on node: {item.path}")
            if reload:
                reload_result = run_bird_configure()
        applied = valid and (reload_result is None or reload_result["returncode"] == 0)
    finally:
        if not applied:
            _restore_changes(written, backups)

    if not applied:
        return {
            "applied": False, "valid": valid, "restored": True,
            "files": [{"resource_key": str(item.path)} for item in changes],
            "backups": {str(path): str(backup) for path, backup in backups.items()},
            "check": check, "reload": reload_result,
        }
    return {
        "applied": True, "valid": True,
        "files": [
            {"resource_key": str(item.path), "sha256": item.sha256, "backup_ref": str(backups[item.path])}
            for item in changes
        ],
        "check": check, "reload": reload_result,
    }


def apply_bird_resource(
    resource_key: str,
    content: str,
    base_sha256: str | None,
    *,
    reload: bool,
    dry_run: bool,
    openwrt: bool = False,
) -> dict[str, Any]:
    """单文件入口复用批量处理，保持原协议的扁平返回结构。"""

    result = apply_bird_resources(
        [{"resource_key": resource_key, "content": content, "base_sha256": base_sha256}],
        reload=reload, dry_run=dry_run, openwrt=openwrt,
    )
    file = result.pop("files")[0]
    if "backups" in result:
        file["backup_ref"] = result.pop("backups")[file["resource_key"]]
    return {**result, **file}


def bird_status() -> dict[str, Any]:
    """返回 BIRD 插件检测结果和 birdc show status 输出。"""

    status_result = run_command(["birdc", "show", "status"], allow_failure=True) if shutil.which("birdc") else None
    return {
        "plugin_type": "bird",
        "detect": bird_detect(),
        "status": status_result,
    }
