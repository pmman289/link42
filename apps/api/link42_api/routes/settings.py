"""站点图标与控制器设置。"""

from __future__ import annotations

import fcntl
import os
import stat
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from link42_common.security import hash_password
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from .. import schemas
from ..config import settings
from ..database import get_db
from ..file_paths import reject_symlink_components
from ..system_settings import (
    DEFAULT_SITE_LOGO_URL,
    DEFAULT_SITE_TITLE,
    SETTING_ADMIN_INITIAL_PASSWORD_PENDING,
    SETTING_ADMIN_PASSWORD_HASH,
    SETTING_ADMIN_USERNAME,
    SETTING_CONTROLLER_URL,
    SETTING_SITE_LOGO_URL,
    SETTING_SITE_TITLE,
    admin_credentials,
    admin_username,
    get_setting,
    set_setting,
)
from ..web_sessions import clear_web_session, lock_web_session

router = APIRouter(tags=["站点设置"])


BRANDING_LOGO_MAX_BYTES = 3 * 1024 * 1024


def uploaded_logo_path() -> Path | None:
    """返回当前上传 Logo 文件路径。"""

    logo_dir = Path(settings.config_dir) / "branding"
    reject_symlink_components(logo_dir)
    for suffix in ["png", "jpg", "webp"]:
        path = logo_dir / f"logo.{suffix}"
        if path.is_file() and not path.is_symlink():
            return path
    return None


@contextmanager
def branding_logo_lock(logo_dir: Path, *, shared: bool = False):
    """用持久锁文件协调线程及不同主控 worker 的 Logo 读写。"""

    reject_symlink_components(logo_dir)
    flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    try:
        descriptor = os.open(logo_dir / ".logo.lock", flags, 0o600)
    except OSError as exc:
        raise HTTPException(status_code=404, detail="managed path is invalid") from exc
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise HTTPException(status_code=404, detail="managed path is invalid")
        fcntl.flock(descriptor, fcntl.LOCK_SH if shared else fcntl.LOCK_EX)
        yield
    finally:
        os.close(descriptor)


def read_uploaded_logo(path: Path) -> tuple[bytes, str]:
    """以不可跟随最终符号链接的方式读取 Logo。"""

    try:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        descriptor = os.open(path, flags)
        with os.fdopen(descriptor, "rb") as source:
            metadata = os.fstat(source.fileno())
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > BRANDING_LOGO_MAX_BYTES:
                raise OSError("invalid logo file")
            data = source.read(BRANDING_LOGO_MAX_BYTES + 1)
        if len(data) > BRANDING_LOGO_MAX_BYTES:
            raise OSError("logo is too large")
    except (OSError, ValueError):
        raise HTTPException(status_code=404, detail="logo not uploaded") from None
    media_type = {
        ".png": "image/png",
        ".jpg": "image/jpeg",
        ".webp": "image/webp",
    }.get(path.suffix.lower(), "application/octet-stream")
    return data, media_type


def detect_logo_extension(content_type: str, data: bytes) -> str:
    """根据 content-type 和文件头判断 Logo 类型。"""

    normalized = content_type.split(";", 1)[0].strip().lower()
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if data.startswith(b"\xff\xd8\xff"):
        return "jpg"
    if data.startswith(b"RIFF") and data[8:12] == b"WEBP":
        return "webp"
    if normalized not in {"image/png", "image/jpeg", "image/jpg", "image/webp"}:
        raise HTTPException(status_code=400, detail="logo must be PNG, JPEG, or WebP")
    raise HTTPException(status_code=400, detail="logo must be PNG, JPEG, or WebP")


@router.get("/branding/logo", include_in_schema=False)
def serve_uploaded_logo() -> Response:
    """返回用户上传并保存在配置目录中的 Logo。"""

    logo_dir = Path(settings.config_dir) / "branding"
    if not logo_dir.exists():
        raise HTTPException(status_code=404, detail="logo not uploaded")
    with branding_logo_lock(logo_dir, shared=True):
        path = uploaded_logo_path()
        if not path:
            raise HTTPException(status_code=404, detail="logo not uploaded")
        data, media_type = read_uploaded_logo(path)
    return Response(content=data, media_type=media_type)


def remove_initial_password_file() -> None:
    """管理员修改密码后删除不再有效的初始密码文件。"""

    path = Path(settings.config_dir) / "initial-admin-password"
    if path.exists() and not path.is_symlink() and path.is_file():
        path.unlink()


@router.get("/api/branding", response_model=schemas.BrandingRead)
def get_branding(db: Session = Depends(get_db)) -> schemas.BrandingRead:
    """公开读取站点品牌展示信息，供登录页使用。"""

    return schemas.BrandingRead(
        site_title=get_setting(db, SETTING_SITE_TITLE) or DEFAULT_SITE_TITLE,
        site_logo_url=get_setting(db, SETTING_SITE_LOGO_URL) or DEFAULT_SITE_LOGO_URL,
    )


@router.get("/api/settings", response_model=schemas.ControllerSettingsRead)
def get_controller_settings(db: Session = Depends(get_db)) -> schemas.ControllerSettingsRead:
    """读取主控 Web 设置。"""

    return schemas.ControllerSettingsRead(
        controller_url=get_setting(db, SETTING_CONTROLLER_URL) or "",
        username=admin_username(db),
        site_title=get_setting(db, SETTING_SITE_TITLE) or DEFAULT_SITE_TITLE,
        site_logo_url=get_setting(db, SETTING_SITE_LOGO_URL) or DEFAULT_SITE_LOGO_URL,
    )


@router.patch("/api/settings", response_model=schemas.ControllerSettingsRead, name="update_controller_settings")
def save_settings(
    payload: schemas.ControllerSettingsUpdate, request: Request, db: Session = Depends(get_db),
) -> schemas.ControllerSettingsRead:
    """保存主控访问地址和管理员凭据。"""

    return update_controller_settings(payload, db, request=request)


def update_controller_settings(
    payload: schemas.ControllerSettingsUpdate,
    db: Session = Depends(get_db),
    *,
    request: Request | None = None,
) -> schemas.ControllerSettingsRead:
    """保存主控访问地址和管理员凭据。"""

    controller_url = payload.controller_url.strip()
    if not controller_url:
        raise HTTPException(status_code=400, detail="controller url is required")
    username = payload.username.strip()
    if not username:
        raise HTTPException(status_code=400, detail="username is required")
    password_hash = hash_password(payload.new_password) if payload.new_password else None
    # 与登录按相同顺序锁定凭据和会话，拒绝旧页面延迟到达的账户变更。
    admin_credentials(db, lock=True)
    if request is not None:
        lock_web_session(request, db)
    set_setting(db, SETTING_CONTROLLER_URL, controller_url)
    set_setting(db, SETTING_ADMIN_USERNAME, username)
    set_setting(db, SETTING_SITE_TITLE, payload.site_title.strip() or DEFAULT_SITE_TITLE)
    if payload.site_logo_url is not None:
        set_setting(db, SETTING_SITE_LOGO_URL, payload.site_logo_url.strip() or DEFAULT_SITE_LOGO_URL)
    if password_hash:
        set_setting(db, SETTING_ADMIN_PASSWORD_HASH, password_hash)
        set_setting(db, SETTING_ADMIN_INITIAL_PASSWORD_PENDING, "")
        clear_web_session(db)
    db.commit()
    if payload.new_password:
        remove_initial_password_file()
    return schemas.ControllerSettingsRead(
        controller_url=controller_url,
        username=username,
        site_title=get_setting(db, SETTING_SITE_TITLE) or DEFAULT_SITE_TITLE,
        site_logo_url=get_setting(db, SETTING_SITE_LOGO_URL) or DEFAULT_SITE_LOGO_URL,
    )


@router.post("/api/settings/logo", response_model=schemas.ControllerSettingsRead)
async def upload_site_logo(
    request: Request,
    db: Session = Depends(get_db),
) -> schemas.ControllerSettingsRead:
    """上传站点 Logo 到配置目录，便于 Docker bind mount 持久化。"""

    data_buffer = bytearray()
    async for chunk in request.stream():
        if len(data_buffer) + len(chunk) > BRANDING_LOGO_MAX_BYTES:
            raise HTTPException(status_code=413, detail="logo file must be no larger than 3 MiB")
        data_buffer.extend(chunk)
    data = bytes(data_buffer)
    if not data:
        raise HTTPException(status_code=400, detail="logo file is required")
    suffix = detect_logo_extension(request.headers.get("content-type", ""), data)
    # 等待其他 worker 的文件锁或数据库提交时不占住事件循环。
    return await run_in_threadpool(store_site_logo, data, suffix, db)


def store_site_logo(data: bytes, suffix: str, db: Session) -> schemas.ControllerSettingsRead:
    """原子替换 Logo，并在同一跨进程临界区提交品牌 URL。"""

    logo_dir = Path(settings.config_dir) / "branding"
    reject_symlink_components(logo_dir)
    logo_dir.mkdir(parents=True, exist_ok=True)
    reject_symlink_components(logo_dir)
    with branding_logo_lock(logo_dir):
        target = logo_dir / f"logo.{suffix}"
        temporary_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="wb", prefix=f".{target.name}.", suffix=".tmp", dir=logo_dir, delete=False,
            ) as temporary:
                temporary_path = Path(temporary.name)
                temporary.write(data)
                temporary.flush()
                os.fsync(temporary.fileno())
            os.replace(temporary_path, target)
            temporary_path = None
        finally:
            if temporary_path is not None:
                temporary_path.unlink(missing_ok=True)
        for stale_suffix in ["png", "jpg", "webp"]:
            if stale_suffix != suffix:
                (logo_dir / f"logo.{stale_suffix}").unlink(missing_ok=True)
        set_setting(db, SETTING_SITE_LOGO_URL, f"/branding/logo?v={time.time_ns()}")
        db.commit()
        return schemas.ControllerSettingsRead(
            controller_url=get_setting(db, SETTING_CONTROLLER_URL) or "",
            username=admin_username(db),
            site_title=get_setting(db, SETTING_SITE_TITLE) or DEFAULT_SITE_TITLE,
            site_logo_url=get_setting(db, SETTING_SITE_LOGO_URL) or DEFAULT_SITE_LOGO_URL,
        )
