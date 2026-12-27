"""管理员批量升级。预检和读取进度不创建任务，进度独立于浏览器会话。"""

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ..database import ensure_sqlite_transaction, get_db
from ..models import AgentUpgradeBatch
from ..schemas.upgrade_batches import (
    UpgradeBatchAction, UpgradeBatchRead, UpgradeBatchStart, UpgradeMigration, UpgradeOverview, UpgradeSelection,
)
from ..schemas.validation import PathId
from ..upgrade_batches import begin_batch, control_batch, overview, read_batch
from ..upgrade_migration import migration_export
from .downloads import resolve_install_script

router = APIRouter(prefix="/api/agent-upgrades", tags=["批量升级"])


@router.get("/plan")
def upgrade_overview(db: Session = Depends(get_db)) -> UpgradeOverview:
    return overview(db)


@router.post("/migration")
def export_upgrade_migration(payload: UpgradeSelection, db: Session = Depends(get_db)) -> UpgradeMigration:
    try:
        installer = resolve_install_script("link42-agent.sh")
    except HTTPException as exc:
        raise HTTPException(status_code=409, detail="找不到可用的 Agent 安装器，请检查主控安装资源目录") from exc
    ensure_sqlite_transaction(db)
    return migration_export(db, payload, installer)


@router.post("/batches")
def start_upgrade_batch(payload: UpgradeBatchStart, db: Session = Depends(get_db)) -> UpgradeBatchRead:
    return begin_batch(db, payload)


@router.get("/batches/{batch_id}")
def get_upgrade_batch(batch_id: PathId, db: Session = Depends(get_db)) -> UpgradeBatchRead:
    batch = db.get(AgentUpgradeBatch, batch_id)
    if not batch:
        raise HTTPException(status_code=404, detail="未找到该升级批次")
    return read_batch(batch)


@router.post("/batches/{batch_id}/control")
def control_upgrade_batch(
    batch_id: PathId, payload: UpgradeBatchAction, db: Session = Depends(get_db),
) -> UpgradeBatchRead:
    return control_batch(db, batch_id, payload)
