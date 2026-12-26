"""登录、会话撤销和管理端身份确认。"""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from link42_common.security import (
    generate_token,
    hash_password,
    hash_token,
    password_hash_needs_update,
    verify_password,
)
from sqlalchemy.orm import Session

from .. import schemas
from ..config import settings
from ..database import get_db
from ..system_settings import (
    SETTING_ADMIN_PASSWORD_HASH,
    admin_credentials,
    admin_username,
    set_setting,
)
from ..web_access import request_is_secure, request_source_ip
from ..web_sessions import (
    SETTING_ADMIN_SESSION_HASH,
    SETTING_ADMIN_SESSION_ISSUED_AT,
    SETTING_ADMIN_SESSION_LAST_USED_AT,
    WEB_SESSION_COOKIE,
    end_web_session,
)

router = APIRouter(tags=["认证"])


LOGIN_FAILURE_LIMIT = 5
LOGIN_FAILURE_WINDOW_SECONDS = 5 * 60
LOGIN_FAILURES: dict[tuple[str, str], deque[float]] = defaultdict(deque)
LOGIN_FAILURES_LOCK = threading.Lock()
LOGIN_CONCURRENCY = threading.BoundedSemaphore(settings.login_concurrency)


def login_rate_key(request: Request, username: str) -> tuple[str, str]:
    """生成登录限流键，同时约束来源和账号两个维度。"""

    return request_source_ip(request) or "unknown", username.strip().casefold()[:80]


def login_retry_after(key: tuple[str, str], now: float | None = None) -> int:
    """返回登录失败窗口内需要等待的秒数，未受限时返回零。"""

    current = time.monotonic() if now is None else now
    rate_keys = [key, (key[0], "*"), ("*", key[1])]
    with LOGIN_FAILURES_LOCK:
        retry_after = 0
        for rate_key in rate_keys:
            failures = LOGIN_FAILURES[rate_key]
            while failures and current - failures[0] >= LOGIN_FAILURE_WINDOW_SECONDS:
                failures.popleft()
            if not failures:
                LOGIN_FAILURES.pop(rate_key, None)
            elif len(failures) >= LOGIN_FAILURE_LIMIT:
                retry_after = max(
                    retry_after,
                    max(1, int(LOGIN_FAILURE_WINDOW_SECONDS - (current - failures[0]))),
                )
        return retry_after


def record_login_failure(key: tuple[str, str]) -> None:
    """记录一次失败登录，并保持内存表大小有界。"""

    current = time.monotonic()
    with LOGIN_FAILURES_LOCK:
        for rate_key in [key, (key[0], "*"), ("*", key[1])]:
            failures = LOGIN_FAILURES[rate_key]
            while failures and current - failures[0] >= LOGIN_FAILURE_WINDOW_SECONDS:
                failures.popleft()
            failures.append(current)
        if len(LOGIN_FAILURES) > 4096:
            for stale_key in list(LOGIN_FAILURES)[:1024]:
                if stale_key != key:
                    LOGIN_FAILURES.pop(stale_key, None)


def clear_login_failures(key: tuple[str, str]) -> None:
    """成功登录后清除对应来源和账号的失败记录。"""

    with LOGIN_FAILURES_LOCK:
        for rate_key in [key, (key[0], "*"), ("*", key[1])]:
            LOGIN_FAILURES.pop(rate_key, None)


def cookie_should_be_secure(request: Request) -> bool:
    """按显式配置或请求协议决定会话 Cookie 是否仅通过 HTTPS 发送。"""

    configured = settings.web_cookie_secure.strip().lower()
    if configured in {"1", "true", "yes", "on"}:
        return True
    if configured in {"0", "false", "no", "off"}:
        return False
    return request_is_secure(request)


def set_web_session_cookie(response: Response, request: Request, token: str) -> None:
    """写入 HttpOnly、SameSite=Strict 的 Web 会话 Cookie。"""

    response.set_cookie(
        WEB_SESSION_COOKIE,
        token,
        max_age=settings.web_session_absolute_seconds,
        httponly=True,
        secure=cookie_should_be_secure(request),
        samesite="strict",
        path="/",
    )


def clear_web_session_cookie(response: Response) -> None:
    """让浏览器立即删除 Web 会话 Cookie。"""

    response.delete_cookie(WEB_SESSION_COOKIE, path="/", httponly=True, samesite="strict")


def login(payload: schemas.LoginRequest, db: Session = Depends(get_db)) -> schemas.LoginResult:
    """验证单用户凭据、迁移旧密码哈希并签发新会话。"""

    username, password_hash = admin_credentials(db)
    if payload.username != username or not password_hash or not verify_password(payload.password, password_hash):
        raise HTTPException(status_code=401, detail="invalid username or password")
    updated_hash = hash_password(payload.password) if password_hash_needs_update(password_hash) else None
    # 慢速校验期间允许其他请求改密，签发会话前必须以最新凭据为准。
    if admin_credentials(db, lock=True) != (username, password_hash):
        raise HTTPException(status_code=401, detail="invalid username or password")
    if updated_hash:
        set_setting(db, SETTING_ADMIN_PASSWORD_HASH, updated_hash)
    token = generate_token("l42web")
    now = time.time()
    set_setting(db, SETTING_ADMIN_SESSION_HASH, hash_token(token))
    set_setting(db, SETTING_ADMIN_SESSION_ISSUED_AT, str(now))
    set_setting(db, SETTING_ADMIN_SESSION_LAST_USED_AT, str(now))
    db.commit()
    return schemas.LoginResult(token=token, username=username)


@router.post("/api/auth/login", response_model=schemas.LoginResult)
def login_endpoint(
    payload: schemas.LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> schemas.LoginResult:
    """对登录请求执行来源限流，并把会话写入安全 Cookie。"""

    key = login_rate_key(request, payload.username)
    retry_after = login_retry_after(key)
    if retry_after:
        raise HTTPException(
            status_code=429,
            detail="too many login attempts",
            headers={"Retry-After": str(retry_after)},
        )
    if not LOGIN_CONCURRENCY.acquire(blocking=False):
        raise HTTPException(
            status_code=429,
            detail="too many concurrent login attempts",
            headers={"Retry-After": "1"},
        )
    try:
        try:
            result = login(payload, db)
        except HTTPException:
            record_login_failure(key)
            raise
    finally:
        LOGIN_CONCURRENCY.release()
    clear_login_failures(key)
    set_web_session_cookie(response, request, result.token)
    return result


@router.post("/api/auth/logout")
def logout(request: Request, response: Response, db: Session = Depends(get_db)) -> dict[str, str]:
    """退出当前 Web 管理端会话。"""

    end_web_session(request, db)
    clear_web_session_cookie(response)
    return {"status": "logged out"}


@router.get("/api/auth/me", response_model=schemas.AuthStatus)
def auth_me(db: Session = Depends(get_db)) -> schemas.AuthStatus:
    """返回当前登录用户。"""

    return schemas.AuthStatus(authenticated=True, username=admin_username(db))
