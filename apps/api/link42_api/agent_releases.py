"""发布清单校验、平台匹配与节点升级计划。"""

from __future__ import annotations

import json
import shlex
from pathlib import Path

from fastapi import HTTPException
from link42_common.version import AGENT_VERSION
from pydantic import ValidationError
from sqlalchemy.orm import Session

from . import models, schemas
from .config import settings
from .file_paths import reject_symlink_components
from .node_runtime import (
    is_node_online,
    json_object,
    node_uses_openwrt_uci,
    parse_version,
)
from .system_settings import SETTING_CONTROLLER_URL, get_setting

AGENT_RELEASE_MANIFEST_MAX_BYTES = 2 * 1024 * 1024


def agent_release_dir() -> Path:
    """返回 Agent 发布资产目录。"""

    return Path(settings.agent_release_dir)


def load_agent_release_manifest() -> dict:
    """读取 Agent release manifest；缺失时返回空 manifest。"""

    release_root = agent_release_dir()
    try:
        reject_symlink_components(release_root)
    except HTTPException:
        raise
    manifest_path = release_root / "manifest.json"
    if not manifest_path.exists():
        return {"latest": None, "minimum_supported": None, "releases": {}}
    try:
        if manifest_path.is_symlink() or not manifest_path.is_file():
            raise HTTPException(status_code=500, detail="invalid agent release manifest")
        if manifest_path.stat().st_size > AGENT_RELEASE_MANIFEST_MAX_BYTES:
            raise HTTPException(status_code=500, detail="agent release manifest is too large")
    except OSError as exc:
        raise HTTPException(status_code=500, detail="invalid agent release manifest") from exc
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=500, detail="invalid agent release manifest") from exc
    if not isinstance(data, dict):
        raise HTTPException(status_code=500, detail="invalid agent release manifest")
    try:
        # 在所有使用方之前统一校验路径、摘要、大小和安装模式，避免
        # download/upgrade-plan 对同一份损坏 manifest 产生不一致行为。
        return schemas.AgentReleaseManifest.model_validate(data).model_dump(mode="python")
    except ValidationError as exc:
        raise HTTPException(status_code=500, detail="invalid agent release manifest") from exc


def normalize_agent_arch(value: str | None) -> str | None:
    """把平台架构规整为 release manifest 使用的短名。"""

    if not value:
        return None
    arch = value.lower()
    if arch in {"x86_64", "amd64"}:
        return "x64"
    if arch in {"aarch64", "arm64"}:
        return "arm64"
    return arch


def agent_platform_candidates(node: models.Node) -> list[str]:
    """根据节点上报平台生成可接受的 release asset key。"""

    platform = json_object(node.agent_platform)
    os_name = str(platform.get("os") or "linux").lower()
    arch = normalize_agent_arch(str(platform.get("arch") or "")) or "x64"
    glibc = platform.get("glibc")
    service_manager = str(platform.get("service_manager") or "").lower()
    candidates: list[str] = []
    if service_manager == "openwrt-uci":
        candidates.append("openwrt-source")
        candidates.append(f"openwrt-{arch}-musl")
    if glibc:
        candidates.append(f"{os_name}-{arch}-glibc{glibc}")
        candidates.append(f"{os_name}-{arch}-glibc")
    candidates.append(f"{os_name}-{arch}")
    return candidates


def select_agent_release_asset(node: models.Node, release: dict) -> tuple[str, dict] | tuple[None, None]:
    """为节点选择匹配的 Agent release asset。"""

    assets = release.get("assets") or {}
    if not isinstance(assets, dict):
        return (None, None)
    candidates = agent_platform_candidates(node)
    for candidate in candidates:
        if candidate in assets:
            asset = assets[candidate]
            return (candidate, asset) if isinstance(asset, dict) else (None, None)
    for candidate in candidates:
        for key, asset in assets.items():
            if key.startswith(candidate) and isinstance(asset, dict):
                return key, asset
    return (None, None)


def resolve_agent_release_asset_path(asset: dict, *, missing_status: int = 404) -> Path:
    """解析并检查 release 资产路径，禁止逃逸和符号链接组件。"""

    release_root = agent_release_dir()
    reject_symlink_components(release_root)
    relative_path = Path(str(asset.get("path") or ""))
    path = release_root / relative_path
    try:
        path.resolve().relative_to(release_root.resolve())
    except (OSError, ValueError) as exc:
        raise HTTPException(status_code=400, detail="invalid agent release asset path") from exc
    try:
        reject_symlink_components(path.parent)
        if path.is_symlink() or not path.exists() or not path.is_file():
            raise HTTPException(status_code=missing_status, detail="agent release asset file not found")
    except OSError as exc:
        raise HTTPException(status_code=missing_status, detail="agent release asset file not found") from exc
    return path


def controller_url_for_agent(db: Session) -> str:
    """返回 Agent 访问主控时应使用的 URL。"""

    try:
        return schemas.ControllerSettingsUpdate.validate_controller_url(
            get_setting(db, SETTING_CONTROLLER_URL) or ""
        ).rstrip("/")
    except ValueError:
        return ""


def build_agent_manual_upgrade_command(node: models.Node, target_version: str | None, db: Session) -> str | None:
    """生成旧 Agent 可执行的覆盖安装命令。"""

    controller_url = controller_url_for_agent(db)
    if not controller_url:
        return None
    env_values = {
        "LINK42_AGENT_VERSION": target_version or "latest",
        "LINK42_SERVER_URL": controller_url,
    }
    env_parts = [f"{key}={shlex.quote(value)}" for key, value in env_values.items()]
    privilege_prefix = "" if str(json_object(node.agent_platform).get("service_manager") or "") == "openwrt-uci" else "sudo "
    return f"curl -fsSL {shlex.quote(controller_url + '/sh/link42-agent.sh')} | {privilege_prefix}env {' '.join(env_parts)} sh"


def build_agent_upgrade_plan(
    node: models.Node,
    db: Session,
    target_version: str | None = None,
    force: bool = False,
) -> schemas.AgentUpgradePlan:
    """生成单节点 Agent 升级计划。"""

    manifest = load_agent_release_manifest()
    releases = manifest.get("releases") or {}
    selected_version = target_version or manifest.get("latest") or AGENT_VERSION
    release = releases.get(selected_version)
    manual_command = build_agent_manual_upgrade_command(node, selected_version, db)
    if not controller_url_for_agent(db):
        return schemas.AgentUpgradePlan(
            node_id=node.id,
            current_version=node.agent_version,
            target_version=selected_version,
            upgrade_mode="unavailable",
            reason="请先在系统设置中配置节点可访问的主控地址",
            status=node.agent_update_status,
        )
    if not isinstance(release, dict):
        return schemas.AgentUpgradePlan(
            node_id=node.id,
            current_version=node.agent_version,
            target_version=selected_version,
            upgrade_mode="unavailable",
            reason="主控缺少目标版本 Agent 资产",
            status=node.agent_update_status,
        )
    platform_key, asset = select_agent_release_asset(node, release)
    if not platform_key or not asset:
        return schemas.AgentUpgradePlan(
            node_id=node.id,
            current_version=node.agent_version,
            target_version=selected_version,
            upgrade_mode="unavailable",
            reason="主控没有匹配该节点平台的 Agent 资产",
            status=node.agent_update_status,
        )
    expected_install_mode = "source" if node_uses_openwrt_uci(node) else "binary"
    if str(asset.get("install_mode") or "binary") != expected_install_mode:
        return schemas.AgentUpgradePlan(
            node_id=node.id,
            current_version=node.agent_version,
            target_version=selected_version,
            upgrade_mode="unavailable",
            reason="主控发布资产与节点服务后端不匹配",
            status=node.agent_update_status,
        )
    try:
        resolve_agent_release_asset_path(asset)
    except HTTPException:
        return schemas.AgentUpgradePlan(
            node_id=node.id,
            current_version=node.agent_version,
            target_version=selected_version,
            upgrade_mode="unavailable",
            reason="主控缺少目标版本 Agent 资产文件",
            status=node.agent_update_status,
        )
    if not is_node_online(node):
        return schemas.AgentUpgradePlan(
            node_id=node.id,
            current_version=node.agent_version,
            target_version=selected_version,
            upgrade_mode="manual",
            reason="节点离线，只能手动覆盖安装",
            manual_command=manual_command,
            status=node.agent_update_status,
        )
    if not force and node.agent_version and parse_version(node.agent_version) >= parse_version(selected_version):
        return schemas.AgentUpgradePlan(
            node_id=node.id,
            current_version=node.agent_version,
            target_version=selected_version,
            upgrade_mode="none",
            reason="当前 Agent 已是目标版本或更高版本",
            manual_command=manual_command,
            status=node.agent_update_status,
        )
    if "agent.self_upgrade" not in set(node.agent_capabilities or []):
        return schemas.AgentUpgradePlan(
            node_id=node.id,
            current_version=node.agent_version,
            target_version=selected_version,
            upgrade_mode="manual",
            reason="当前 Agent 不支持自升级",
            manual_command=manual_command,
            status=node.agent_update_status,
        )
    return schemas.AgentUpgradePlan(
        node_id=node.id,
        current_version=node.agent_version,
        target_version=selected_version,
        upgrade_mode="self_upgrade",
        matched_platform=platform_key,
        matched_asset=schemas.AgentReleaseAsset.model_validate(asset),
        manual_command=manual_command,
        status=node.agent_update_status,
    )
