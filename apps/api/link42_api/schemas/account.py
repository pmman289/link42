"""管理端认证、站点品牌和控制器设置。"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

from pydantic import BaseModel, Field, field_validator

from .validation import (
    _validate_display_text,
    _validate_optional_asset_url,
    _validate_optional_http_url,
)


class LoginRequest(BaseModel):
    """登录请求。"""

    username: str = Field(min_length=1, max_length=80)
    password: str = Field(min_length=1, max_length=255, repr=False)


class LoginResult(BaseModel):
    """登录成功响应。"""

    token: str = Field(repr=False)
    username: str


class AuthStatus(BaseModel):
    """当前 Web 会话认证状态响应。"""

    authenticated: bool
    username: str | None = None


class BrandingRead(BaseModel):
    """站点品牌信息响应。"""

    site_title: str = "Link42"
    site_logo_url: str = "/logo.png"


class ControllerSettingsRead(BaseModel):
    """主控设置读取响应。"""

    controller_url: str
    username: str
    site_title: str = "Link42"
    site_logo_url: str = "/logo.png"


class ControllerSettingsUpdate(BaseModel):
    """主控设置更新请求。"""

    controller_url: str = Field(min_length=1, max_length=255)
    username: str = Field(min_length=1, max_length=80)
    site_title: str = Field(default="Link42", min_length=1, max_length=80)
    site_logo_url: str | None = Field(default=None, max_length=500)
    new_password: str | None = Field(default=None, min_length=6, max_length=255, repr=False)

    @field_validator("controller_url")
    @classmethod
    def validate_controller_url(cls, value: str) -> str:
        """主控地址必须是 Agent 可访问的绝对 HTTP(S) URL。"""

        validated = _validate_optional_http_url(value)
        if not validated:
            raise ValueError("controller URL is required")
        if urlparse(validated).path not in {"", "/"}:
            raise ValueError("controller URL must not contain a path")
        url = validated.removesuffix("/")
        match = re.fullmatch(
            r"(https?)://([a-z0-9_][a-z0-9_.-]*|\[[a-f0-9:.]+(?:%[a-z0-9_.-]+)?\])(:[0-9]+)?",
            url, re.IGNORECASE | re.ASCII,
        )
        if not match or len(url) > 255 or ".." in url:
            raise ValueError("invalid agent controller URL")
        host = match[2].removesuffix(".")
        # 浏览器会把缩写、十六进制等数字主机解释成另一个 IPv4 地址。
        if re.fullmatch(r"[0-9]+|0[xX][a-fA-F0-9]*", host.rsplit(".", 1)[-1]):
            try:
                ipaddress.IPv4Address(host)
            except ValueError as exc:
                raise ValueError("invalid agent controller URL") from exc
        return f"{match[1].lower()}://{match[2]}{match[3] or ''}"

    @field_validator("username", "site_title")
    @classmethod
    def validate_operator_text(cls, value: str) -> str:
        """用户名和站点标题会进入日志/HTML 文本，拒绝控制字符并统一空白。"""

        cleaned = _validate_display_text(value, "operator text")
        if not cleaned:
            raise ValueError("value must not be empty")
        return cleaned

    @field_validator("site_logo_url")
    @classmethod
    def validate_site_logo_url(cls, value: str | None) -> str | None:
        """校验站点 logo 地址。"""

        return _validate_optional_asset_url(value)
