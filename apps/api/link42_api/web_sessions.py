"""单用户 Web 会话的读取、续期与失效处理。"""

from __future__ import annotations

import math
import time

from fastapi import HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from link42_common.security import verify_token

from .config import settings
from .database import ensure_sqlite_transaction
from .models import SystemSetting
from .system_settings import set_setting


SETTING_ADMIN_SESSION_HASH = "admin_session_hash"
SETTING_ADMIN_SESSION_ISSUED_AT = "admin_session_issued_at"
SETTING_ADMIN_SESSION_LAST_USED_AT = "admin_session_last_used_at"
WEB_SESSION_COOKIE = "link42_session"
WEB_CSRF_HEADER = "x-link42-csrf"
_SESSION_KEYS = (SETTING_ADMIN_SESSION_HASH, SETTING_ADMIN_SESSION_ISSUED_AT, SETTING_ADMIN_SESSION_LAST_USED_AT)


def bearer_token_from_request(request: Request) -> str | None:
    """从 Authorization header 中提取 Bearer token。"""

    authorization = request.headers.get("authorization", "")
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        return None
    return token.strip()


def web_session_token_from_request(request: Request) -> tuple[str | None, str | None]:
    """优先读取 Bearer 会话，并兼容浏览器使用的 HttpOnly Cookie。"""

    bearer = bearer_token_from_request(request)
    if bearer:
        return bearer, "bearer"
    cookie = request.cookies.get(WEB_SESSION_COOKIE, "").strip()
    return (cookie, "cookie") if cookie else (None, None)


def clear_web_session(db: Session) -> None:
    """清除服务端保存的单用户 Web 会话。"""

    set_setting(db, SETTING_ADMIN_SESSION_HASH, "")
    set_setting(db, SETTING_ADMIN_SESSION_ISSUED_AT, "")
    set_setting(db, SETTING_ADMIN_SESSION_LAST_USED_AT, "")


def request_uses_cookie_session(request: Request) -> bool:
    """判断当前 Web 请求是否依赖 Cookie 而非显式 Bearer Token。"""

    return not bearer_token_from_request(request) and bool(request.cookies.get(WEB_SESSION_COOKIE))


def _session_snapshot(db: Session, token: str | None, *, lock: bool = False) -> dict[str, str]:
    """同一次查询读取三项设置，修改前在事务内重读，不能续期或撤销另一场登录。"""

    if not token:
        raise HTTPException(status_code=401, detail="not authenticated")
    query = select(SystemSetting.key, SystemSetting.value).where(SystemSetting.key.in_(_SESSION_KEYS))
    if lock:
        ensure_sqlite_transaction(db, immediate=True)
        query = query.with_for_update()
    values = dict(db.execute(query).all())
    stored = values.get(SETTING_ADMIN_SESSION_HASH)
    if not stored or not verify_token(token, stored):
        raise HTTPException(status_code=401, detail="not authenticated")
    return values


def _session_times(values: dict[str, str], now: float) -> tuple[float, float] | None:
    """没有时间戳的旧会话按首次使用补齐，已损坏或超时的会话必须重新登录。"""

    try:
        issued = float(values.get(SETTING_ADMIN_SESSION_ISSUED_AT) or now)
        last = float(values.get(SETTING_ADMIN_SESSION_LAST_USED_AT) or issued)
    except ValueError:
        return None
    if (
        not math.isfinite(issued) or not math.isfinite(last) or not 0 < issued <= last <= now
        or now - issued > settings.web_session_absolute_seconds
        or now - last > settings.web_session_idle_seconds
    ):
        return None
    return issued, last


def lock_web_session(request: Request, db: Session) -> None:
    """对高敏写操作在提交事务中再检查一次当前会话，不提前释放写锁。"""

    token, _ = web_session_token_from_request(request)
    values = _session_snapshot(db, token, lock=True)
    if not _session_times(values, time.time()):
        raise HTTPException(status_code=401, detail="session expired")


def require_web_session(request: Request, db: Session) -> None:
    """正常鉴权只读一次，短空闲窗口内也会定期续期。"""

    token, _ = web_session_token_from_request(request)
    values = _session_snapshot(db, token)
    now = time.time()
    times = _session_times(values, now)
    renewal = min(60.0, settings.web_session_idle_seconds / 3)
    if times and values.get(SETTING_ADMIN_SESSION_ISSUED_AT) and now - times[1] < renewal:
        return
    values = _session_snapshot(db, token, lock=True)
    now = time.time()
    times = _session_times(values, now)
    if not times:
        clear_web_session(db)
        db.commit()
        raise HTTPException(status_code=401, detail="session expired")
    if not values.get(SETTING_ADMIN_SESSION_ISSUED_AT) or now - times[1] >= renewal:
        set_setting(db, SETTING_ADMIN_SESSION_ISSUED_AT, str(times[0]))
        set_setting(db, SETTING_ADMIN_SESSION_LAST_USED_AT, str(now))
    db.commit()


def end_web_session(request: Request, db: Session) -> None:
    """登出与鉴权可能使用不同事务，不能让旧请求注销刚刚签发的新会话。"""

    token, _ = web_session_token_from_request(request)
    _session_snapshot(db, token, lock=True)
    clear_web_session(db)
    db.commit()
