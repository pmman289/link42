"""把写入冲突转换为 API 统一的 HTTP 409 响应。"""

from fastapi import HTTPException
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session


def commit_unique_or_conflict(db: Session, detail: str) -> None:
    """把数据库唯一约束竞态转换成稳定的业务冲突响应。"""

    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail=detail) from exc


def flush_unique_or_conflict(db: Session, detail: str) -> None:
    """把 flush 阶段的唯一约束竞态转换成稳定冲突响应。"""

    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail=detail) from exc
