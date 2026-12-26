"""第三方令牌的认证、权限和令牌生成。"""

from __future__ import annotations

import secrets

from fastapi import Depends, Request
from link42_common.security import verify_token
from link42_common.time import utc_now
from sqlalchemy import or_, select, update
from sqlalchemy.orm import Session

from . import models, schemas
from .api_errors import api_error
from .database import get_db
from .database_results import affected_rows
from .looking_glass_permissions import LOOKING_GLASS_BIRD_ROUTE_SCOPE as LOOKING_GLASS_BIRD_ROUTE_SCOPE
from .looking_glass_permissions import LOOKING_GLASS_NODE_READ_SCOPE as LOOKING_GLASS_NODE_READ_SCOPE
from .looking_glass_permissions import key_active
from .revisions import token_revision
from .web_access import request_source_ip
from .web_sessions import bearer_token_from_request


def generate_integration_token() -> tuple[str, str, str]:
    """生成第三方集成 Token，并返回明文、可检索前缀和尾部提示。"""

    public_id = secrets.token_hex(8)
    secret = secrets.token_urlsafe(32)
    token_prefix = f"l42lg_{public_id}"
    token = f"{token_prefix}_{secret}"
    return token, token_prefix, token[-10:]


def integration_token_prefix(token: str) -> str | None:
    """从第三方 Token 中提取可用于数据库检索的前缀。"""

    if len(token) > 512:
        return None
    parts = token.split("_", 2)
    if len(parts) != 3 or parts[0] != "l42lg" or not parts[1] or not parts[2]:
        return None
    return f"{parts[0]}_{parts[1]}"


def require_looking_glass_api_key(
    request: Request,
    db: Session = Depends(get_db),
) -> models.IntegrationApiKey:
    """校验 Looking Glass 第三方 API Token，并返回对应授权记录。"""

    token = bearer_token_from_request(request)
    prefix = integration_token_prefix(token or "")
    if not token or not prefix:
        raise api_error(401, "invalid_api_key", "API Token 无效或已过期")
    key = models.IntegrationApiKey
    api_key = db.scalar(select(key).where(key.token_prefix == prefix))
    now = utc_now()
    if api_key is None or not key_active(api_key, now) or not verify_token(token, api_key.token_hash):
        raise api_error(401, "invalid_api_key", "API Token 无效或已过期")
    used = db.execute(
        update(key)
        .where(
            key.id == api_key.id, key.token_hash == api_key.token_hash,
            key.enabled.is_(True), key.revoked_at.is_(None),
            or_(key.expires_at.is_(None), key.expires_at > now),
        )
        .values(last_used_at=now, last_used_ip=request_source_ip(request))
        .execution_options(synchronize_session="fetch")
    )
    if affected_rows(used) != 1:
        raise api_error(401, "invalid_api_key", "API Token 无效或已过期")
    db.refresh(api_key)
    # 仅返回本次已认证的只读快照。提交后 ORM 自动刷新不能把它换成新轮换的密钥。
    db.expunge(api_key)
    db.commit()
    return api_key


def require_looking_glass_scope(api_key: models.IntegrationApiKey, scope: str) -> None:
    """校验第三方 API Token 是否包含指定权限范围。"""

    if not isinstance(api_key.scopes, list) or scope not in api_key.scopes:
        raise api_error(403, "permission_denied", "API Token 缺少访问权限")


def token_metadata(api_key: models.IntegrationApiKey) -> schemas.IntegrationApiTokenRead:
    result = schemas.IntegrationApiTokenRead.model_validate(api_key)
    result.revision = token_revision(api_key)
    return result


def token_read_with_plaintext(api_key: models.IntegrationApiKey, token: str) -> schemas.IntegrationApiTokenCreateResult:
    """生成包含一次性明文 Token 的管理端响应。"""

    base = token_metadata(api_key).model_dump()
    return schemas.IntegrationApiTokenCreateResult(**base, token=token)
