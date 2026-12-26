"""主控进程存活状态。"""

from __future__ import annotations

from fastapi import APIRouter

router = APIRouter(tags=["健康检查"])


@router.get("/api/health")
def health() -> dict[str, str]:
    """健康检查接口，用于确认 API 进程可响应。"""
    return {"status": "ok"}
