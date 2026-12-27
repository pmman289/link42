"""受限安装资源和发布清单下载。"""

from __future__ import annotations

import hashlib
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from .. import schemas
from ..agent_releases import (
    compatible_release_protocol,
    load_agent_release_manifest,
    resolve_agent_release_asset_path,
)
from ..config import settings
from ..database import get_db
from ..file_paths import reject_symlink_components
from ..node_runtime import require_agent
from ..schemas.validation import parse_url_id

router = APIRouter(tags=["安装资源"])


def _install_roots() -> tuple[Path, ...]:
    """显式指定目录时只使用该目录，防止错用另一个版本的脚本或资产。"""

    if settings.install_asset_dir is not None:
        return (Path(settings.install_asset_dir),)
    base = Path("/opt/link42")
    module = Path(__file__).resolve()
    if tuple(module.parts[-5:-1]) == ("apps", "api", "link42_api", "routes"):
        return base, module.parents[4]
    return (base,)


@router.get("/sh/{script_name}", include_in_schema=False)
def download_install_script(script_name: str) -> FileResponse:
    """公开安装脚本；固定白名单，同时支持镜像和源码部署。"""

    path = resolve_install_script(script_name)
    return FileResponse(path, media_type="text/plain", headers={"Cache-Control": "no-cache"})


def resolve_install_script(script_name: str) -> Path:
    """下载和迁移导出的校验和必须指向同一份安装器。"""

    scripts = {
        "link42-agent.sh": "deploy/sh/link42-agent.sh",
        "udp2raw.sh": "udp2raw_sh/udp2raw.sh",
    }
    relative_path = scripts.get(script_name)
    if relative_path is None:
        raise HTTPException(status_code=404, detail="install script not found")
    for root in _install_roots():
        path = root / relative_path
        reject_symlink_components(path.parent)
        if path.is_symlink():
            raise HTTPException(status_code=404, detail="install script not found")
        if path.is_file():
            return path
    raise HTTPException(status_code=404, detail="install script not found")


def _download_release(version: str | None) -> dict:
    manifest = load_agent_release_manifest()
    selected = manifest.get("latest") if version in {None, "latest"} else version
    release = (manifest.get("releases") or {}).get(selected)
    if not isinstance(release, dict):
        raise HTTPException(status_code=404, detail="agent release not found")
    if not compatible_release_protocol(release):
        raise HTTPException(status_code=409, detail="incompatible agent release protocol")
    return release


@router.get("/res/link42/{filename}", include_in_schema=False)
@router.get("/res/link42/{version}/{filename}", include_in_schema=False)
def download_install_asset(filename: str, version: str | None = None) -> Response:
    """将安装脚本的稳定文件名映射到经过校验的 release manifest。"""

    is_checksum = filename.endswith(".sha256")
    asset_name = filename.removesuffix(".sha256") if is_checksum else filename
    platform = {
        "link42-agent-linux-x64": "linux-x64",
        "link42-agent-source.tar.gz": "openwrt-source",
    }.get(asset_name)
    if platform is None:
        raise HTTPException(status_code=404, detail="agent release asset not found")
    release = _download_release(version)
    asset = (release.get("assets") or {}).get(platform)
    if not isinstance(asset, dict):
        raise HTTPException(status_code=404, detail="agent release asset not found")
    path = resolve_agent_release_asset_path(asset)
    headers = {"Cache-Control": "no-cache"}
    if is_checksum:
        return Response(f"{asset['sha256']}  {asset_name}\n", media_type="text/plain", headers=headers)
    return FileResponse(path, filename=asset_name, headers=headers)


@router.get("/sh/udp2raw_bin/{asset_name}", include_in_schema=False)
def download_udp2raw_install_asset(asset_name: str) -> Response:
    """独立安装入口只公开已随项目打包的白名单二进制。"""

    is_checksum = asset_name.endswith(".sha256")
    binary_name = asset_name[:-7] if is_checksum else asset_name
    path = resolve_udp2raw_asset_path(binary_name)
    if is_checksum:
        with path.open("rb") as handle:
            digest = hashlib.file_digest(handle, "sha256").hexdigest()
        return Response(f"{digest}  {binary_name}\n", media_type="text/plain", headers={"Cache-Control": "no-cache"})
    return FileResponse(path, headers={"Cache-Control": "no-cache"})


@router.get("/api/agent/releases", response_model=schemas.AgentReleaseManifest)
def list_agent_releases() -> schemas.AgentReleaseManifest:
    """返回主控内置的 Agent release manifest。"""

    return schemas.AgentReleaseManifest.model_validate(load_agent_release_manifest())


@router.get("/api/agent/releases/{version}/download")
def download_agent_release(version: str, platform: str) -> FileResponse:
    """Agent 下载匹配平台的版本化二进制。"""

    release = _download_release(version)
    asset = (release.get("assets") or {}).get(platform)
    if not isinstance(asset, dict):
        raise HTTPException(status_code=404, detail="agent release asset not found")
    path = resolve_agent_release_asset_path(asset)
    return FileResponse(path, filename=path.name)


@router.get("/api/agent/releases/{version}/sha256")
def agent_release_sha256(version: str, platform: str) -> dict[str, str]:
    """返回 Agent release asset 的 SHA256。"""

    release = _download_release(version)
    asset = (release.get("assets") or {}).get(platform)
    if not isinstance(asset, dict) or not asset.get("sha256"):
        raise HTTPException(status_code=404, detail="agent release asset not found")
    # hash 接口与下载接口必须针对同一份实际存在的普通文件作答，避免
    # manifest 指向丢失/链接文件时返回看似可信但不可下载的摘要。
    resolve_agent_release_asset_path(asset)
    return {"sha256": str(asset["sha256"])}


def resolve_udp2raw_asset_path(asset_name: str) -> Path:
    """安装入口和 Agent API 共用固定白名单及安全路径解析。"""

    allowed = {
        "udp2raw_amd64",
        "udp2raw_amd64_hw_aes",
        "udp2raw_x86",
        "udp2raw_x86_asm_aes",
        "udp2raw_arm",
        "udp2raw_arm_asm_aes",
        "udp2raw_mips24kc_le",
        "udp2raw_mips24kc_le_asm_aes",
        "udp2raw_mips24kc_be",
        "udp2raw_mips24kc_be_asm_aes",
    }
    if asset_name not in allowed:
        raise HTTPException(status_code=404, detail="udp2raw asset not found")
    roots = (
        base / directory
        for base in _install_roots()
        for directory in ("plugins/udp2raw/assets", "udp2raw_sh/udp2raw_bin")
    )
    for root in roots:
        path = root / asset_name
        try:
            reject_symlink_components(root)
            if path.is_symlink() or not path.exists() or not path.is_file():
                continue
        except OSError:
            continue
        return path
    raise HTTPException(status_code=404, detail="udp2raw asset not found")


@router.get("/api/agent/plugins/udp2raw/assets/{asset_name}")
def get_udp2raw_asset(
    asset_name: str,
    request: Request,
    db: Session = Depends(get_db),
) -> FileResponse:
    """为已鉴权 Agent 提供主控内置的 udp2raw 二进制资产。"""

    try:
        node_id = parse_url_id(request.headers.get("X-Link42-Node-ID", ""))
    except ValueError as exc:
        raise HTTPException(status_code=401, detail="invalid agent credentials") from exc
    token = request.headers.get("X-Link42-Agent-Token", "")
    require_agent(db, node_id, token)
    path = resolve_udp2raw_asset_path(asset_name)
    with path.open("rb") as handle:
        digest = hashlib.file_digest(handle, "sha256")
    return FileResponse(path, headers={"X-Link42-Asset-SHA256": digest.hexdigest()})
