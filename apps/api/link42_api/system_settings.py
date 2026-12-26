"""站点默认值与系统设置读写，事务由调用者管理。"""

from __future__ import annotations

from sqlalchemy.orm import Session

from . import models

DEFAULT_ADMIN_USERNAME = "pmman"
ADMIN_USERNAME = DEFAULT_ADMIN_USERNAME
SETTING_ADMIN_USERNAME = "admin_username"
SETTING_ADMIN_PASSWORD_HASH = "admin_password_hash"
SETTING_ADMIN_INITIAL_PASSWORD_PENDING = "admin_initial_password_pending"
SETTING_CONTROLLER_URL = "controller_url"
SETTING_SITE_TITLE = "site_title"
SETTING_SITE_LOGO_URL = "site_logo_url"
SETTING_CONTROLLER_VERSION = "controller_version"
DEFAULT_SITE_TITLE = "Link42"
DEFAULT_SITE_LOGO_URL = "/logo.png"


def admin_username(db: Session) -> str:
    """读取当前管理员用户名，旧库默认 pmman。"""

    return get_setting(db, SETTING_ADMIN_USERNAME) or DEFAULT_ADMIN_USERNAME


def get_setting(db: Session, key: str) -> str | None:
    """读取系统设置值。"""

    setting = db.get(models.SystemSetting, key)
    return setting.value if setting else None


def set_setting(db: Session, key: str, value: str) -> None:
    """写入系统设置值。"""

    setting = db.get(models.SystemSetting, key)
    if setting:
        setting.value = value
    else:
        db.add(models.SystemSetting(key=key, value=value))
