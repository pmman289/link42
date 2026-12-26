"""wg-quick 配置的文件快照和本机部署回执。回执不包含配置正文或实例标识。"""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json
import logging
import os
from pathlib import Path
import re
import tempfile
from typing import Any

from .validation import atomic_write_bytes, ensure_managed_directory, read_existing_bytes


WIREGUARD_CONFIG_MAX_BYTES = 512 * 1024
_RECEIPT = re.compile(rb"link42-wg-v1 [a-f0-9]{64}\n")
logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ConfigFile:
    content: bytes
    identity: tuple[int, int, int, int]


def _identity(path: Path) -> tuple[int, int, int, int]:
    info = path.lstat()
    return info.st_dev, info.st_ino, info.st_mtime_ns, info.st_ctime_ns


def read_config(path: Path) -> ConfigFile | None:
    try:
        before = _identity(path)
    except FileNotFoundError:
        return None
    content = read_existing_bytes(path, max_bytes=WIREGUARD_CONFIG_MAX_BYTES)
    if _identity(path) != before:
        raise RuntimeError("WireGuard config changed while reading")
    return ConfigFile(content, before)


def require_config(path: Path, expected: ConfigFile | None, *, previous: bool = False) -> None:
    if read_config(path) != expected:
        prefix = "previous " if previous else ""
        raise RuntimeError(f"{prefix}WireGuard config changed during deployment: {path}")


def replace_config(path: Path, content: bytes, expected: ConfigFile | None) -> ConfigFile:
    """等写盘完成后再复查原文件。新建时以排他方式发布，不能覆盖期间出现的文件。"""

    ensure_managed_directory(path.parent)
    with tempfile.TemporaryDirectory(dir=path.parent, prefix=".link42-wg-") as directory:
        staged = Path(directory) / "config"
        atomic_write_bytes(staged, content)
        identity = _identity(staged)
        require_config(path, expected)
        if expected is None:
            os.link(staged, path)
            staged.unlink()
        else:
            staged.replace(path)
    current = read_config(path)
    # link/rename 会改变 ctime，其余元数据应与刚刚写入的文件一致。
    if current is None or current.content != content or current.identity[:3] != identity[:3]:
        raise RuntimeError(f"WireGuard config changed during deployment: {path}")
    return current


def _receipt_path(path: Path) -> Path:
    return path.with_name(f".{path.name}.link42-receipt")


def _receipt(payload: dict[str, Any], config: ConfigFile) -> bytes:
    # 重试可能换任务号或依赖，只绑定配置实例、部署参数和实际写出的文件。
    fields = (
        payload.get("config_identity"), payload.get("node_id"), payload.get("interface_id"),
        payload["interface_name"], payload.get("previous_interface_name"),
        payload.get("rename_with_rollback", False), payload.get("enable_on_boot", False),
        payload.get("expected_config_sha256"), config.identity, sha256(config.content).hexdigest(),
    )
    digest = sha256(json.dumps(fields, separators=(",", ":")).encode()).hexdigest()
    return f"link42-wg-v1 {digest}\n".encode()


def _read_receipt(path: Path) -> bytes | None:
    try:
        record = read_existing_bytes(_receipt_path(path), max_bytes=128)
    except FileNotFoundError:
        return None
    if not _RECEIPT.fullmatch(record):
        raise ValueError("invalid WireGuard deployment receipt")
    return record


def receipt_matches(path: Path, payload: dict[str, Any], config: ConfigFile) -> bool:
    try:
        return _read_receipt(path) == _receipt(payload, config)
    except (OSError, ValueError):
        return False


def record_success(path: Path, payload: dict[str, Any], config: ConfigFile) -> bool:
    """只在实际部署成功后写入。磁盘故障不能使已提交的改名回退到已删除的源文件。"""

    try:
        _read_receipt(path)
        atomic_write_bytes(_receipt_path(path), _receipt(payload, config))
        return True
    except (OSError, ValueError):
        logger.warning("无法保存 WireGuard 部署回执，重试前需核对节点配置 %s", path)
        return False


def forget_receipt(path: Path) -> None:
    # 配置删除、改名或再次发布都会使原文件身份失效。遗留回执也不会匹配同名新文件。
    try:
        if _read_receipt(path) is not None:
            _receipt_path(path).unlink(missing_ok=True)
    except (OSError, ValueError):
        logger.warning("无法清理已失效的 WireGuard 部署回执 %s", path)
