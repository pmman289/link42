"""端口台账的读写隔离、查询开销和范围调整回归。"""

import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine, event, select
from sqlalchemy.orm import Session

from link42_api import main, models, schemas
from link42_api.database import Base


@pytest.fixture
def db():
    """提供两个独立的节点，事务行为与主控相同。"""

    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine, autoflush=False) as session:
        session.add_all(models.Node(name=name, agent_token_hash="unused") for name in ("one", "two"))
        session.commit()
        yield session
    engine.dispose()


def test_inventory_read_cost_and_read_only(db):
    """首次读取不写入设置或提交无关更改，数据量增长时查询次数保持不变。"""

    db.add_all(models.PortInventoryEntry(node_id=1, protocol="UDP", port=p) for p in range(23000, 23100))
    db.commit()
    statements = []

    @event.listens_for(db.get_bind(), "before_cursor_execute")
    def collect(_connection, _cursor, statement, _params, _context, _many):
        statements.append(statement.partition(" ")[0])

    inventory = main.get_port_inventory(1, db=db)
    assert len(inventory.entries) == 100
    assert inventory.setting == schemas.PortInventorySettingRead()
    assert (statements.count("SELECT"), len(statements)) == (2, 2)
    assert db.scalar(select(models.PortInventorySetting)) is None

    db.get(models.Node, 1).name = "uncommitted"
    main.get_port_inventory(1, db=db)
    db.rollback()
    assert db.get(models.Node, 1).name == "one"


@pytest.mark.parametrize("query", ["%", "_", "4256", "manual", "TCP", "a/b", "  trAcE "])
def test_search_matches_literal_text_and_metadata(db, query):
    """模糊查询按字面匹配搜索词，也可查来源和进程。"""

    db.add_all([
        models.PortInventoryEntry(
            node_id=1, protocol="TCP", port=23000, purpose="100%_a/b", detected_process="trace", detected_pid="4256",
        ),
        models.PortInventoryEntry(node_id=1, protocol="UDP", port=23001, source="socket"),
        models.PortInventoryEntry(node_id=2, protocol="TCP", port=23002, purpose=query),
    ])
    db.commit()
    assert [item.port for item in main.get_port_inventory(1, query, db).entries] == [23000]


def test_range_changes_keep_existing_notes_editable(db):
    """缩小范围后可以更新老端口的说明，改端口时仍校验新范围和冲突。"""

    entry = main.create_port_inventory_entry(1, schemas.PortInventoryEntryCreate(protocol="tcp", port=23), db)
    entry_id = entry.id
    setting = main.update_port_inventory_range(1, schemas.PortInventorySettingUpdate(range_start=80, range_end=81), db)
    assert main.get_port_inventory(1, db=db).setting == setting
    main.create_port_inventory_entry(1, schemas.PortInventoryEntryCreate(protocol="tcp", port=80), db)
    updated = main.update_port_inventory_entry(1, entry_id, schemas.PortInventoryEntryUpdate(purpose="legacy"), db)
    assert (updated.port, updated.purpose) == (23, "legacy")
    for port, status in [(24, 400), (80, 409)]:
        with pytest.raises(HTTPException) as exc:
            main.update_port_inventory_entry(1, entry_id, schemas.PortInventoryEntryUpdate(port=port), db)
        assert exc.value.status_code == status
        db.rollback()
    main.update_port_inventory_entry(1, entry_id, schemas.PortInventoryEntryUpdate(port=81), db)
    assert [item.port for item in main.get_port_inventory(1, db=db).entries] == [80, 81]


def test_cross_node_writes_and_unknown_nodes_are_rejected(db):
    entry = main.create_port_inventory_entry(1, schemas.PortInventoryEntryCreate(protocol="tcp", port=42), db)
    entry_id = entry.id
    for request in (
        lambda: main.update_port_inventory_entry(2, entry_id, schemas.PortInventoryEntryUpdate(port=81), db),
        lambda: main.delete_port_inventory_entry(2, entry_id, db),
        lambda: main.get_port_inventory(999, db=db),
        lambda: main.create_port_inventory_entry(999, schemas.PortInventoryEntryCreate(protocol="tcp", port=80), db),
        lambda: main.update_port_inventory_range(999, schemas.PortInventorySettingUpdate(range_start=1, range_end=90), db),
    ):
        with pytest.raises(HTTPException) as exc:
            request()
        assert exc.value.status_code == 404
        db.rollback()
    assert main.get_port_inventory(1, db=db).entries[0].port == 42
    main.delete_port_inventory_entry(1, entry_id, db)
    assert main.get_port_inventory(1, db=db).entries == []
