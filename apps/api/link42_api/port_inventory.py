"""节点端口台账。读取无副作用，范围约束仅适用于新增或改号。"""

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import String, or_, select
from sqlalchemy.orm import Session, joinedload

from . import models, schemas
from .database import ensure_sqlite_transaction, get_db
from .revisions import HttpResponse, RevisionHeader, check_revision, node_revision, resource_revision, set_revision
from .schemas.validation import PathId
from .write_conflicts import commit_unique_or_conflict, flush_unique_or_conflict

router = APIRouter(prefix="/api/nodes/{node_id}/port-inventory")
Entry = models.PortInventoryEntry
Setting = models.PortInventorySetting


def _entry_read(entry: Entry) -> schemas.PortInventoryEntryRead:
    result = schemas.PortInventoryEntryRead.model_validate(entry)
    result.revision = resource_revision("port-entry", result.model_dump(exclude={"revision"}))
    return result


def _range_revision(node_version: str, start: int | None, end: int | None) -> str:
    """空范围也绑定当前节点，编辑单条用途不会使范围草稿过期。"""

    return resource_revision("port-range", node_version, start, end)


def _lock_node(db: Session, node_id: int, revision: str | None = None) -> models.Node:
    """同一节点的范围修改和条目写入共享校验边界。"""

    ensure_sqlite_transaction(db, immediate=True)
    node = db.scalar(select(models.Node).where(models.Node.id == node_id).with_for_update())
    if node is None:
        raise HTTPException(status_code=404, detail="node not found")
    if revision is not None:
        check_revision(revision, node_revision(node))
    return node


def _require_entry(db: Session, node_id: int, entry_id: int, revision: str | None) -> Entry:
    _lock_node(db, node_id)
    entry = db.scalar(select(Entry).where(Entry.id == entry_id, Entry.node_id == node_id))
    if entry is None:
        raise HTTPException(status_code=404, detail="port entry not found")
    if revision is not None:
        check_revision(revision, _entry_read(entry).revision or "")
    return entry


def _validate_port(db: Session, node_id: int, port: int) -> None:
    setting = db.scalar(select(Setting).where(Setting.node_id == node_id))
    if setting and setting.range_start is not None and setting.range_end is not None:
        if not setting.range_start <= port <= setting.range_end:
            raise HTTPException(status_code=400, detail="port is outside configured range")


@router.get("", response_model=schemas.PortInventoryRead)
def get_port_inventory(
    node_id: PathId, q: str | None = None, db: Session = Depends(get_db),
    revision: RevisionHeader = None, response: HttpResponse = None,
) -> schemas.PortInventoryRead:
    """在同一快照中读取插件打开时的节点、范围和条目。"""

    ensure_sqlite_transaction(db)
    row = db.execute(
        select(models.Node, Setting.range_start, Setting.range_end)
        .options(joinedload(models.Node.ipv4_addresses))
        .outerjoin(Setting, Setting.node_id == models.Node.id)
        .where(models.Node.id == node_id)
    ).unique().one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail="node not found")
    node, start, end = row
    version = node_revision(node)
    check_revision(revision, version)
    set_revision(response, _range_revision(version, start, end))
    query = select(Entry).where(Entry.node_id == node_id)
    if keyword := (q or "").strip():
        columns = (
            Entry.purpose, Entry.protocol, Entry.source, Entry.detected_process,
            Entry.detected_pid, Entry.detected_source, Entry.port.cast(String),
        )
        query = query.where(or_(*(column.icontains(keyword, autoescape=True) for column in columns)))
    return schemas.PortInventoryRead(
        setting=schemas.PortInventorySettingRead(range_start=start, range_end=end),
        entries=[_entry_read(item) for item in db.scalars(query.order_by(Entry.port, Entry.protocol))],
    )


@router.put("/range", response_model=schemas.PortInventorySettingRead)
def update_port_inventory_range(
    node_id: PathId,
    payload: schemas.PortInventorySettingUpdate,
    db: Session = Depends(get_db),
    revision: RevisionHeader = None,
    response: HttpResponse = None,
) -> schemas.PortInventorySettingRead:
    """缩小范围时保留历史条目。"""

    node = _lock_node(db, node_id)
    if payload.range_start > payload.range_end:
        raise HTTPException(status_code=400, detail="range_start must be less than or equal to range_end")
    setting = db.scalar(select(Setting).where(Setting.node_id == node_id))
    version = node_revision(node)
    check_revision(revision, _range_revision(
        version, setting.range_start if setting else None, setting.range_end if setting else None,
    ))
    if setting is None:
        setting = Setting(node_id=node_id)
        db.add(setting)
    setting.range_start = payload.range_start
    setting.range_end = payload.range_end
    set_revision(response, _range_revision(version, payload.range_start, payload.range_end))
    commit_unique_or_conflict(db, "port inventory setting already exists")
    return schemas.PortInventorySettingRead(**payload.model_dump())


def _save_entry(db: Session, entry: Entry) -> schemas.PortInventoryEntryRead:
    """固定本次写入的响应，避免提交后读到下一次修改。"""

    flush_unique_or_conflict(db, "port entry already exists")
    result = _entry_read(entry)
    commit_unique_or_conflict(db, "port entry already exists")
    return result


@router.post("/entries", response_model=schemas.PortInventoryEntryRead)
def create_port_inventory_entry(
    node_id: PathId,
    payload: schemas.PortInventoryEntryCreate,
    db: Session = Depends(get_db),
    revision: RevisionHeader = None,
) -> schemas.PortInventoryEntryRead:
    """以节点、协议和端口的数据库唯一约束处理并发添加。"""

    _lock_node(db, node_id, revision)
    _validate_port(db, node_id, payload.port)
    entry = Entry(node_id=node_id, **payload.model_dump())
    db.add(entry)
    return _save_entry(db, entry)


@router.patch("/entries/{entry_id}", response_model=schemas.PortInventoryEntryRead)
def update_port_inventory_entry(
    node_id: PathId,
    entry_id: PathId,
    payload: schemas.PortInventoryEntryUpdate,
    db: Session = Depends(get_db),
    revision: RevisionHeader = None,
) -> schemas.PortInventoryEntryRead:
    """允许修改范围外旧条目的备注，修改协议或端口仍按当前范围校验。"""

    entry = _require_entry(db, node_id, entry_id, revision)
    data = payload.model_dump(exclude_unset=True)
    port = data.get("port", entry.port)
    if port != entry.port or data.get("protocol", entry.protocol) != entry.protocol:
        _validate_port(db, node_id, port)
    for key, value in data.items():
        setattr(entry, key, value)
    return _save_entry(db, entry)


@router.delete("/entries/{entry_id}")
def delete_port_inventory_entry(
    node_id: PathId, entry_id: PathId, db: Session = Depends(get_db), revision: RevisionHeader = None,
) -> dict[str, str]:
    """仅允许删除当前节点的记录。"""

    db.delete(_require_entry(db, node_id, entry_id, revision))
    db.commit()
    return {"status": "deleted"}
