"""独立验证扫描结果的批量合并与旧候选保护。"""
import json

from fastapi import HTTPException
import pytest
from sqlalchemy import create_engine, event, select
from sqlalchemy.orm import Session

from link42_agent import system, task_handlers
from link42_agent.config import AgentConfig
from link42_api import database, main, models, schemas
from link42_common.agent_protocol import AGENT_BODY_LIMIT


@pytest.fixture
def db(monkeypatch):
    engine = create_engine("sqlite://")
    database.Base.metadata.create_all(engine)
    monkeypatch.setattr("link42_api.routes.agent.lock_authenticated_agent", lambda *_: None)
    with Session(engine, autoflush=False, expire_on_commit=False) as session:
        session.add(models.Node(id=1, name="node", agent_token_hash="unused"))
        session.commit()
        yield session
    engine.dispose()


def entry(name="wg0", **overrides):
    return {
        "path": f"/etc/wireguard/{name}.conf", "content": "[Interface]\n",
        "parsed": {"name": name, "peers": []}, **overrides,
    }


def submit(db, **result):
    task = models.AgentTask(node_id=1, type="wireguard.import_scan", status="running", payload={})
    db.add(task)
    db.commit()
    main.agent_task_result(
        task.id, schemas.AgentTaskResultRequest(node_id=1, token="token", status="succeeded", result=result), db
    )
    db.refresh(task)
    return task


def test_duplicate_scan_paths_have_one_candidate_and_last_value(db):
    submit(db, candidates=[entry(), entry(content="updated")])
    records = db.scalars(select(models.ImportCandidate)).all()
    assert len(records) == 1
    assert records[0].parsed["raw_config"] == "updated"


@pytest.mark.parametrize("result", [
    {}, {"candidates": "bad"}, {"candidates": [None, entry("bad", content=[])]},
    {"candidates": [], "partial": True},
    {"candidates": [entry("valid"), {"path": "bad"}]},
])
def test_incomplete_scan_never_removes_earlier_candidates(db, result):
    submit(db, candidates=[entry("earlier")])
    task = submit(db, **result)
    assert "earlier" in {c.interface_name for c in main.list_import_candidates(1, db)}
    assert task.result["partial"] is True
    submit(db, candidates=[])
    assert main.list_import_candidates(1, db) == []


def test_scan_avoids_per_path_reads_and_suppresses_gre_conflicts(db):
    connection = models.Connection(protocol_type="gre", name="gre")
    connection.endpoints = [models.ConnectionEndpoint(node_id=1, role="local", interface_name="wg0")]
    db.add(connection)
    db.commit()
    statements = []
    event.listen(db.get_bind(), "before_cursor_execute", lambda conn, cursor, sql, *_: statements.append(sql))
    batch = [entry(f"wg{i}") for i in range(40)]
    submit(db, candidates=batch)
    submit(db, candidates=batch)
    reads = [sql for sql in statements if "from import_candidates" in sql.lower()]
    assert len(reads) <= 2
    assert len(main.list_import_candidates(1, db)) == 39
    assert db.scalar(select(models.ImportCandidate).where(models.ImportCandidate.interface_name == "wg0")) is None


def test_import_extras_cannot_become_internal_deployment_instructions(db):
    extras = {"previous_interface_name": "other", "custom_config": "[Peer]", "middleware": {"type": "mimic"}}
    submit(db, candidates=[entry(parsed={"name": "wg0", "extras": extras, "peers": [
        {"public_key": "public", "extras": extras},
    ]})])
    record = db.scalar(select(models.ImportCandidate))
    result = main.import_candidate(1, schemas.ImportRequest(candidate_id=record.id), db)
    for item in [result, result.peers[0]]:
        assert not set(extras).intersection(item.extras)


def test_import_rejects_unreadable_legacy_snapshot(db):
    candidate = models.ImportCandidate(node_id=1, path="wg0.conf", interface_name="wg0",
                                       parsed={"name": "wg0", "raw_config": {}})
    db.add(candidate)
    db.commit()
    with pytest.raises(HTTPException) as caught:
        main.import_candidate(1, schemas.ImportRequest(candidate_id=candidate.id), db)
    assert caught.value.status_code == 409
    assert not candidate.imported


def test_scan_size_includes_parsed_config_and_escaping(tmp_path, monkeypatch):
    monkeypatch.setattr(system.shutil, "which", lambda _: "/usr/bin/wg-quick")
    for name in ("a", "b", "c"):
        (tmp_path / f"{name}.conf").write_text("[Interface]\n" + ("PostUp = echo " + "\\" * 800 + "\n") * 120)
    (tmp_path / "d.conf").write_text("[Interface]\n")
    report = task_handlers.wireguard_import_scan({}, AgentConfig("http://unused", 1, "test", wireguard_dir=str(tmp_path)))
    assert len(json.dumps(report, ensure_ascii=False).encode()) < AGENT_BODY_LIMIT
    assert report["partial"] is True
    assert report["candidates"][-1]["path"] == str(tmp_path / "d.conf")


def test_upgrade_collapses_duplicate_candidates_before_creating_index(monkeypatch):
    engine = create_engine("sqlite://")
    monkeypatch.setattr(database, "engine", engine)
    with engine.begin() as conn:
        conn.exec_driver_sql("CREATE TABLE nodes (id INTEGER PRIMARY KEY, name TEXT)")
        conn.exec_driver_sql("CREATE TABLE wg_interfaces (id INTEGER PRIMARY KEY, node_id INTEGER, name TEXT)")
        conn.exec_driver_sql("CREATE TABLE import_candidates (id INTEGER PRIMARY KEY, node_id INTEGER, path TEXT, "
                             "interface_name TEXT, parsed JSON, imported BOOLEAN)")
        conn.exec_driver_sql("INSERT INTO import_candidates VALUES (1,1,'a','a','{}',1), (2,1,'a','a','{}',0),"
                             "(3,1,'b','b','{}',0), (4,1,'b','b','{}',0), (5,2,'b','b','{}',0)")
    database.ensure_sqlite_point_to_point_constraints()
    database.ensure_sqlite_point_to_point_constraints()
    with engine.connect() as conn:
        assert conn.exec_driver_sql("SELECT id FROM import_candidates ORDER BY id").scalars().all() == [1, 4, 5]
        assert any(row[2] == 1 for row in conn.exec_driver_sql("PRAGMA index_list(import_candidates)"))
    engine.dispose()
