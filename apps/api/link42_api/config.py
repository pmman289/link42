"""按启动边界校验主控配置，敏感配置不进入日志与设置接口。"""
from __future__ import annotations

from ipaddress import ip_network
from pathlib import Path
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """环境变量覆盖 .env。管理员由数据库和一次性引导文件管理。"""

    model_config = SettingsConfigDict(env_prefix="LINK42_", env_file=".env", hide_input_in_errors=True)

    database_url: str = Field(default="sqlite:///./link42.db", repr=False, exclude=True)
    config_dir: str = "/link42/config"
    web_dist_dir: str | None = None
    agent_release_dir: str = "/opt/link42/releases/agent"
    install_asset_dir: str | None = None
    master_key: SecretStr | None = Field(default=None, exclude=True, repr=False)
    master_key_file: str | None = None

    # 兼容旧 .env，不允许通过环境变量重新设置管理员或覆盖资源下载源。
    admin_username: str | None = None
    admin_password: SecretStr | None = Field(default=None, exclude=True, repr=False)
    agent_install_script_url: str | None = None
    agent_res_base_url: str | None = None

    agent_offline_after_seconds: int = Field(default=60, gt=0)
    sqlite_busy_timeout_ms: int = Field(default=5000, gt=0, le=2**31 - 1)
    login_concurrency: int = Field(default=8, gt=0)
    log_level: str = "INFO"
    web_session_idle_seconds: int = Field(default=8 * 60 * 60, ge=60)
    web_session_absolute_seconds: int = Field(default=7 * 24 * 60 * 60, ge=60)
    web_cookie_secure: str = "auto"
    trusted_proxy_cidrs: str = ""
    cors_allowed_origins: str = ""

    @field_validator("log_level")
    @classmethod
    def check_log_level(cls, value: str) -> str:
        level = value.strip().upper()
        if level not in {"DEBUG", "INFO", "WARNING", "WARN", "ERROR", "CRITICAL"}:
            raise ValueError("invalid log level")
        return level

    @field_validator("database_url", "config_dir", "agent_release_dir")
    @classmethod
    def require_location(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("storage location must not be blank")
        return value

    @field_validator("install_asset_dir")
    @classmethod
    def check_asset_dir(cls, value: str | None) -> str | None:
        if value is not None:
            path = Path(value)
            if not path.is_absolute() or path.parent == path or ".." in path.parts:
                raise ValueError("installation assets require an absolute directory below root")
        return value

    @field_validator("web_cookie_secure")
    @classmethod
    def check_cookie_policy(cls, value: str) -> str:
        policy = value.strip().lower()
        if policy not in {"auto", "1", "true", "yes", "on", "0", "false", "no", "off"}:
            raise ValueError("invalid Secure cookie policy")
        return policy

    @field_validator("trusted_proxy_cidrs")
    @classmethod
    def check_networks(cls, value: str) -> str:
        return ",".join(str(ip_network(item.strip(), strict=False)) for item in value.split(",") if item.strip())

    @field_validator("cors_allowed_origins")
    @classmethod
    def check_origins(cls, value: str) -> str:
        origins = []
        for raw in value.split(","):
            origin = raw.strip().rstrip("/")
            if not origin:
                continue
            url = urlsplit(origin)
            if (url.scheme not in {"http", "https"} or not url.hostname or url.username is not None
                    or url.path or url.query or url.fragment or url.port == 0
                    or any(char in origin for char in "*?#\\") or any(char.isspace() for char in origin)):
                raise ValueError("CORS requires explicit HTTP(S) origins without credentials or paths")
            origins.append(origin)
        return ",".join(origins)


settings = Settings()
