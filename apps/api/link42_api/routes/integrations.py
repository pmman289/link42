"""第三方集成令牌的创建、轮换、吊销与删除。"""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, HTTPException
from link42_common.security import hash_token
from link42_common.time import utc_now
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from .. import models, schemas
from ..database import get_db
from ..database_results import affected_rows
from ..looking_glass_access import generate_integration_token, token_read_with_plaintext
from ..looking_glass_permissions import cancel_token_queries, lock_token, permits_queries
from ..schemas.validation import PathId
from ..system_settings import admin_username

router = APIRouter(tags=["集成令牌"])
logger = logging.getLogger(__name__)


@router.get("/api/integrations/looking-glass/tokens", response_model=schemas.IntegrationApiTokenList)
def list_looking_glass_tokens(db: Session = Depends(get_db)) -> schemas.IntegrationApiTokenList:
    """列出 Looking Glass 第三方 API Token 元数据。"""

    tokens = list(db.scalars(select(models.IntegrationApiKey).order_by(models.IntegrationApiKey.id)))
    return schemas.IntegrationApiTokenList(items=[schemas.IntegrationApiTokenRead.model_validate(token) for token in tokens])


@router.post("/api/integrations/looking-glass/tokens", response_model=schemas.IntegrationApiTokenCreateResult)
def create_looking_glass_token(
    payload: schemas.IntegrationApiTokenCreate,
    db: Session = Depends(get_db),
) -> schemas.IntegrationApiTokenCreateResult:
    """创建 Looking Glass 第三方 API Token，并仅本次返回明文。"""

    token, token_prefix, token_hint = generate_integration_token()
    api_key = models.IntegrationApiKey(
        name=payload.name.strip(),
        token_prefix=token_prefix,
        token_hash=hash_token(token),
        token_hint=token_hint,
        scopes=payload.scopes,
        allowed_node_ids=[],
        enabled=True,
        expires_at=payload.expires_at,
        created_by=admin_username(db),
    )
    db.add(api_key)
    db.commit()
    db.refresh(api_key)
    logger.info("创建 Looking Glass API Token id=%s scopes=%s", api_key.id, api_key.scopes)
    return token_read_with_plaintext(api_key, token)


@router.patch("/api/integrations/looking-glass/tokens/{token_id}", response_model=schemas.IntegrationApiTokenRead)
def update_looking_glass_token(
    token_id: PathId,
    payload: schemas.IntegrationApiTokenUpdate,
    db: Session = Depends(get_db),
) -> models.IntegrationApiKey:
    """更新 Looking Glass 第三方 API Token 元数据。"""

    api_key = lock_token(db, token_id)
    if payload.enabled is True and api_key.revoked_at is not None:
        raise HTTPException(status_code=409, detail="rotate the revoked token before enabling it")
    if payload.name is not None:
        api_key.name = payload.name.strip()
    if payload.scopes is not None:
        api_key.scopes = payload.scopes
    if payload.enabled is not None:
        api_key.enabled = payload.enabled
    if "expires_at" in payload.model_fields_set:
        api_key.expires_at = payload.expires_at
    if not permits_queries(api_key, utc_now()):
        cancel_token_queries(db, token_id)
    db.commit()
    db.refresh(api_key)
    logger.info("更新 Looking Glass API Token id=%s enabled=%s scopes=%s", api_key.id, api_key.enabled, api_key.scopes)
    return api_key


@router.post("/api/integrations/looking-glass/tokens/{token_id}/rotate", response_model=schemas.IntegrationApiTokenCreateResult)
def rotate_looking_glass_token(token_id: PathId, db: Session = Depends(get_db)) -> schemas.IntegrationApiTokenCreateResult:
    """轮换 Looking Glass 第三方 API Token，并仅本次返回新明文。"""

    api_key = lock_token(db, token_id)
    cancel_token_queries(db, token_id)
    token, token_prefix, token_hint = generate_integration_token()
    api_key.token_prefix = token_prefix
    api_key.token_hash = hash_token(token)
    api_key.token_hint = token_hint
    api_key.enabled = True
    api_key.revoked_at = None
    db.commit()
    db.refresh(api_key)
    logger.info("轮换 Looking Glass API Token id=%s", api_key.id)
    return token_read_with_plaintext(api_key, token)


@router.post("/api/integrations/looking-glass/tokens/{token_id}/revoke", response_model=schemas.IntegrationApiTokenRead)
def revoke_looking_glass_token(token_id: PathId, db: Session = Depends(get_db)) -> models.IntegrationApiKey:
    """吊销 Looking Glass 第三方 API Token 并保留审计记录。"""

    api_key = lock_token(db, token_id)
    api_key.enabled = False
    api_key.revoked_at = api_key.revoked_at or utc_now()
    cancel_token_queries(db, token_id)
    db.commit()
    db.refresh(api_key)
    logger.info("吊销 Looking Glass API Token id=%s", api_key.id)
    return api_key


@router.delete("/api/integrations/looking-glass/tokens/{token_id}")
def delete_looking_glass_token(token_id: PathId, db: Session = Depends(get_db)) -> dict[str, str]:
    """彻底删除 Looking Glass 第三方 API Token 和关联查询记录。"""

    api_key = lock_token(db, token_id)
    cancel_token_queries(db, token_id)
    removed = db.execute(delete(models.LookingGlassQuery).where(models.LookingGlassQuery.api_key_id == token_id))
    db.delete(api_key)
    db.commit()
    logger.info("删除 Looking Glass API Token id=%s queries=%s", token_id, affected_rows(removed))
    return {"status": "deleted"}
