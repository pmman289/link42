"""发布清单校验、平台匹配与节点升级计划。"""

from __future__ import annotations

import json
import re
import shlex
from pathlib import Path

from fastapi import HTTPException
from link42_common.version import AGENT_PROTOCOL_VERSION, AGENT_VERSION
from pydantic import ValidationError
from sqlalchemy.orm import Session

from . import models, schemas
from .config import settings
from .file_paths import reject_symlink_components
from .node_runtime import (
    agent_satisfies_task,
    is_node_online,
    json_object,
    node_uses_openwrt_uci,
    parse_version,
)
from .system_settings import SETTING_CONTROLLER_URL, get_setting

AGENT_RELEASE_MANIFEST_MAX_BYTES = 2 * 1024 * 1024
OFFLINE_REASON = "节点离线，只能手动覆盖安装"
_RELEASE_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.+-]+)?")


def valid_release_version(version: str | None) -> bool:
    return bool(version and len(version) <= 32 and _RELEASE_VERSION.fullmatch(version))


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
    except (OSError, ValueError, RecursionError) as exc:
        raise HTTPException(status_code=500, detail="invalid agent release manifest") from exc
    if not isinstance(data, dict):
        raise HTTPException(status_code=500, detail="invalid agent release manifest")
    try:
        # 在所有使用方之前统一校验路径、摘要、大小和安装模式，避免
        # download/upgrade-plan 对同一份损坏 manifest 产生不一致行为。
        return schemas.AgentReleaseManifest.model_validate(data).model_dump(mode="python")
    except ValidationError as exc:
        raise HTTPException(status_code=500, detail="invalid agent release manifest") from exc


def compatible_release_protocol(release: dict) -> bool:
    """旧清单可以没有协议字段。显式版本同时约束升级计划、领取和安装下载。"""

    protocol = release.get("protocol_version")
    return protocol is None or protocol == AGENT_PROTOCOL_VERSION


def normalize_agent_arch(value: str | None) -> str | None:
    """把平台架构规整为 release manifest 使用的短名。"""

    if not value:
        return None
    arch = value.lower()
    if arch in {"x86_64", "amd64"}:
        return "x64"
    if arch in {"aarch64", "arm64"}:
        return "arm64"
    return arch if re.fullmatch(r"[a-z0-9_]{1,48}", arch) else None


def agent_upgrade_platform(node: models.Node) -> dict[str, str]:
    """仅保存影响升级的字段，避免接口列表、内核补丁或插件变化使计划失效。"""

    platform = json_object(node.agent_platform)
    manager = str(platform.get("service_manager") or "").lower()
    if not manager:
        if node_uses_openwrt_uci(node):
            manager = "openwrt-uci"
        elif "service:systemd" in (node.agent_capabilities or []):
            manager = "systemd"
    libc = str(platform.get("libc") or "").lower()
    if not libc and platform.get("glibc"):
        libc = "glibc"
    if str(platform.get("distro_id") or "").lower() == "alpine":
        libc = "musl"
    return {
        "os": str(platform.get("os") or "linux").lower(),
        "arch": normalize_agent_arch(str(platform.get("arch") or "")) or "",
        "libc": libc,
        "glibc": str(platform.get("glibc") or platform.get("libc_version") or "") if libc == "glibc" else "",
        "service_manager": manager,
    }


def _glibc_version(value: str) -> tuple[int, int, int] | None:
    match = re.fullmatch(r"([0-9]{1,5})\.([0-9]{1,5})(?:\.([0-9]{1,5}))?", value)
    return (int(match[1]), int(match[2]), int(match[3] or 0)) if match else None


def agent_platform_candidates(node: models.Node, assets: dict | None = None) -> list[str]:
    """同架构 glibc 按可用基线降序选择，musl 及 OpenWrt 只使用源码。"""

    platform = agent_upgrade_platform(node)
    arch = platform["arch"]
    if platform["service_manager"] == "openwrt-uci":
        if platform["os"] not in {"linux", "openwrt"}:
            return []
        return ["openwrt-source"] + ([f"openwrt-{arch}-musl"] if arch else [])
    if platform["os"] != "linux":
        return []
    if platform["libc"] == "musl" or json_object(node.agent_platform).get("is_openwrt") is True:
        return ["openwrt-source"]
    if platform["libc"] not in {"", "glibc"}:
        return []
    if not arch and json_object(node.agent_platform).get("arch"):
        return []

    # 旧版未上报架构或 glibc 版本时只提供本地探测的覆盖安装命令，禁止自动下发 x64。
    generic = f"linux-{arch or 'x64'}"
    if not platform["glibc"]:
        return [generic]
    current = _glibc_version(platform["glibc"])
    if current is None:
        return []
    glibc = f"{generic}-glibc"
    if assets is None:
        return [glibc + platform["glibc"], glibc, generic]
    baselines: list[tuple[tuple[int, int, int], str]] = []
    for key in assets:
        if not isinstance(key, str):
            continue
        family, marker, suffix = key.partition("-glibc")
        if family == generic and marker and (baseline := _glibc_version(suffix)):
            baselines.append((baseline, key))
    if baselines:
        # 构建脚本还会把同一程序发布为 linux-x64，禁止用该别名绕过最低版本。
        return [key for minimum, key in sorted(baselines, reverse=True) if minimum <= current]
    return [glibc, generic]


def select_agent_release_asset(node: models.Node, release: dict) -> tuple[str, dict] | tuple[None, None]:
    """为节点选择匹配的 Agent release asset。"""

    assets = release.get("assets") or {}
    if not isinstance(assets, dict):
        return (None, None)
    for candidate in agent_platform_candidates(node, assets):
        asset = assets.get(candidate)
        if isinstance(asset, dict):
            return candidate, asset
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


def _asset_available(asset: dict) -> bool:
    """领取事务只核对实际文件与字节数，完整摘要由 Agent 在执行前校验。"""

    try:
        size = resolve_agent_release_asset_path(asset).stat().st_size
        return 0 < size <= 512 * 1024 * 1024 and (asset.get("size") is None or asset["size"] == size)
    except (HTTPException, OSError):
        return False


def controller_url_for_agent(
    db: Session, node: models.Node | None = None, *, default_url: str | None = None,
) -> str:
    """只有未指定地址的节点才继承系统设置。无效的地址不能静默换成其他来源。"""

    url = node.agent_controller_url if node is not None else None
    if url is None:
        url = default_url if default_url is not None else get_setting(db, SETTING_CONTROLLER_URL)
    try:
        return schemas.ControllerSettingsUpdate.validate_controller_url(url or "")
    except ValueError:
        return ""


def build_agent_manual_upgrade_command(
    node: models.Node, target_version: str | None, db: Session, *, default_url: str | None = None,
) -> str | None:
    """生成旧 Agent 可执行的覆盖安装命令。"""

    controller_url = controller_url_for_agent(db, node, default_url=default_url)
    if not controller_url or (
        target_version and target_version != "latest"
        and not valid_release_version(target_version)
    ):
        return None
    env_values = {
        "LINK42_AGENT_VERSION": target_version or "latest",
        "LINK42_SERVER_URL": controller_url,
    }
    env_parts = [f"{key}={shlex.quote(value)}" for key, value in env_values.items()]
    openwrt = node_uses_openwrt_uci(node) or json_object(node.agent_platform).get("is_openwrt") is True
    privilege_prefix = "" if openwrt else "sudo "
    protocol = controller_url.split(":", 1)[0].lower()
    # 子 shell 隔离 trap 和 umask。拒绝重定向及 206 等非完整响应，curl 失败不执行文件。
    return (
        "(umask 077 && installer=$(mktemp /tmp/link42-agent.XXXXXX) && "
        """trap 'rm -f "$installer"' 0 && trap 'exit 1' HUP INT TERM && """
        f"code=$(curl -qfsS --max-redirs 0 --globoff --proto '={protocol}' "
        "--connect-timeout 15 --max-time 120 --max-filesize 1048576 "
        f"""-o "$installer" -w '%{{http_code}}' '{controller_url}/sh/link42-agent.sh') && """
        '[ "$code" = 200 ] && [ -s "$installer" ] && '
        f"""{privilege_prefix}env {' '.join(env_parts)} sh "$installer")"""
    )


def build_agent_upgrade_plan(
    node: models.Node,
    db: Session,
    target_version: str | None = None,
    force: bool = False,
    *,
    manifest: dict | None = None,
    default_url: str | None = None,
) -> schemas.AgentUpgradePlan:
    """生成单节点 Agent 升级计划。"""

    if manifest is None:
        manifest = load_agent_release_manifest()
    releases = manifest.get("releases") or {}
    selected_version = target_version or manifest.get("latest") or AGENT_VERSION
    release = releases.get(selected_version)

    def plan(mode: str, reason: str, command: str | None = None) -> schemas.AgentUpgradePlan:
        return schemas.AgentUpgradePlan(
            node_id=node.id, current_version=node.agent_version, target_version=selected_version,
            upgrade_mode=mode, reason=reason, manual_command=command, status=node.agent_update_status,
        )

    if not valid_release_version(selected_version):
        return plan("unavailable", "目标版本格式无效，请核对 Agent 发布清单")
    manual_command = build_agent_manual_upgrade_command(node, selected_version, db, default_url=default_url)
    if not manual_command:
        return plan("unavailable", "请先在节点信息或系统设置中配置节点可访问的主控地址")
    if not isinstance(release, dict):
        return plan("unavailable", "主控缺少目标版本 Agent 资产")
    if not compatible_release_protocol(release):
        return plan("unavailable", f"目标 Agent 协议版本与主控不兼容，请使用协议 {AGENT_PROTOCOL_VERSION} 的发布资产")

    platform = agent_upgrade_platform(node)
    platform_key, asset = select_agent_release_asset(node, release)
    if not platform_key or not asset:
        if platform["service_manager"] == "openwrt-uci":
            return plan("unavailable", "OpenWrt 需要兼容的源码包，请检查节点系统和主控的 openwrt-source 资产")
        if platform["libc"] == "musl":
            return plan("unavailable", "musl 节点需要源码包，请先在主控发布 openwrt-source 再手动覆盖安装")
        if platform["os"] == "linux" and platform["arch"] == "x64" and _glibc_version(platform["glibc"]):
            return plan("unavailable", f"请先发布 glibc 基线不高于 {platform['glibc']} 的 Linux x64 构建，再覆盖安装")
        return plan("unavailable", "主控没有匹配该节点系统、架构和 C 库版本的资产，请发布兼容构建后再升级")

    manager = platform["service_manager"]
    source = platform_key == "openwrt-source" or manager == "openwrt-uci"
    expected_install_mode = "source" if source else "binary"
    if asset.get("install_mode", "binary") != expected_install_mode:
        return plan("unavailable", "主控发布资产与节点服务后端不匹配")
    if not _asset_available(asset):
        return plan("unavailable", "主控缺少目标版本 Agent 资产文件或文件大小与清单不符")

    # 公共安装器只识别两个稳定别名，不能用它去覆盖另一种架构或更低基线的程序。
    installer_key = "openwrt-source" if source else "linux-x64"
    installer_asset = release["assets"].get(installer_key)
    if (
        not installer_asset or installer_asset.get("install_mode") != expected_install_mode
        or installer_asset["sha256"].lower() != asset["sha256"].lower()
        or (not source and platform["arch"] not in {"", "x64"})
        or (installer_key != platform_key and not _asset_available(installer_asset))
    ):
        manual_command = None

    def manual(reason: str) -> schemas.AgentUpgradePlan:
        if not manual_command:
            return plan("unavailable", f"{reason}，请先为安装器准备兼容的发布资产")
        return plan("manual", reason, manual_command)

    if not force and node.agent_version and parse_version(node.agent_version) >= parse_version(selected_version):
        return plan("none", "当前 Agent 已是目标版本或更高版本")
    # 0.6.34 主控附带的 Agent 是 0.6.28。旧升级器拒绝 OpenWrt 的 /var 符号链接，
    # 必须先在节点本地用安装器迁移升级目录。force 也不能修复旧升级器。
    if (
        manager == "openwrt-uci" and parse_version(node.agent_version) <= (0, 6, 34)
        and parse_version(selected_version) >= (0, 7, 0)
    ):
        return manual("旧版 OpenWrt Agent 无法使用默认升级目录，请在节点上以 root 手动覆盖安装")
    if source and manager != "openwrt-uci":
        return manual("musl Linux 需要用安装器手动覆盖源码包，请先确认 Python 3.9 及以上环境")
    if not source and (not platform["arch"] or not platform["glibc"]):
        return manual("未确认节点架构或 C 库版本，请先核对目标版本要求再手动覆盖安装")
    if manager == "systemd" and json_object(node.agent_platform).get("has_systemd_run") is False:
        return manual("节点缺少 systemd-run，无法独立调度升级，请手动覆盖安装")
    # 旧升级器只替换固定路径，且无法证明默认服务属于当前进程。
    # 该检查同时作用于预览、强制升级及领取旧队列中的任务。
    if manager == "systemd" and parse_version(node.agent_version) < (0, 7, 0):
        return manual(
            "旧版 systemd Agent 无法核实当前服务和程序路径，请在节点上手动覆盖安装。"
            "自定义实例须指定原服务名和安装路径，避免覆盖默认实例"
        )
    if manager not in {"systemd", "openwrt-uci"}:
        return manual("节点服务后端不支持自升级，请手动覆盖安装")
    if not agent_satisfies_task(node, "agent.self_upgrade"):
        return manual("当前 Agent 不支持自升级")
    if not is_node_online(node):
        return manual(OFFLINE_REASON)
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


def agent_release_download_url(controller_url: str, version: str, platform: str) -> str:
    return f"{controller_url}/api/agent/releases/{version}/download?platform={platform}"


def agent_upgrade_snapshot_error(db: Session, node: models.Node, task: models.AgentTask) -> str | None:
    """在领取事务中重新选包。旧任务没有 force 或快照时也须校验下载地址和清单。"""

    payload = task.payload
    version = payload.get("target_version")
    force = payload.get("force", False)
    if not isinstance(version, str) or not version or not isinstance(force, bool):
        return "Agent 升级任务参数无效，请重新创建升级计划"
    if force and not payload.get("current_version"):
        return "强制升级缺少原节点版本，请重新创建升级计划"
    if payload.get("current_version", node.agent_version) != node.agent_version:
        return "节点版本已变化，请重新创建升级计划"
    if "agent_platform" in payload and payload["agent_platform"] != agent_upgrade_platform(node):
        return "节点平台已变化，请重新创建升级计划"
    try:
        plan = build_agent_upgrade_plan(node, db, target_version=version, force=force)
    except (HTTPException, OSError):
        return "主控发布清单不可用，请检查发布目录并重新创建升级计划"
    if plan.upgrade_mode != "self_upgrade" or not plan.matched_platform or not plan.matched_asset:
        return plan.reason or "节点已无法执行本次自升级"
    platform = plan.matched_platform
    asset = plan.matched_asset
    if (
        payload.get("platform", platform) != platform
        or payload.get("download_url") != agent_release_download_url(controller_url_for_agent(db, node), version, platform)
        or payload.get("sha256") != asset.sha256
        or payload.get("size") != asset.size
        or payload.get("upgrade_mode", "binary") != asset.install_mode
    ):
        return "Agent 升级平台、主控地址或发布资产已变化，请重新创建升级计划"
    return None
