"""验证结构版本、自动备份与并发引导是否有一致的持久化结果。"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime
import json
import sqlite3
import stat

import pytest
from sqlalchemy import create_engine, event, inspect
from sqlalchemy.orm import sessionmaker

from link42_api import database, main, migrations, models, startup, storage_migration
from link42_api.secret_store import decrypt_text
from link42_common.version import CONTROLLER_VERSION


@pytest.fixture
def runtime(tmp_path, monkeypatch):
    path = tmp_path / "state" / "旧版本 #1.db"
    path.parent.mkdir()
    engine = create_engine(f"sqlite:///{path}")
    factory = sessionmaker(bind=engine, autoflush=False)
    monkeypatch.setattr(database, "engine", engine)
    monkeypatch.setattr(database, "SessionLocal", factory)
    monkeypatch.setattr(main, "SessionLocal", factory)
    monkeypatch.setattr(main.settings, "database_url", str(engine.url))
    monkeypatch.setattr(main.settings, "config_dir", str(tmp_path / "private"))
    try:
        yield path
    finally:
        engine.dispose()


def _seed_legacy(path):
    with closing(sqlite3.connect(path)) as db, db:
        db.executescript("""
            CREATE TABLE nodes(id INTEGER PRIMARY KEY, name VARCHAR(80), public_ip TEXT, agent_token_hash TEXT);
            INSERT INTO nodes VALUES(1, 'edge', '2001:db8::1', 'hash');
            CREATE TABLE wg_interfaces(id INTEGER PRIMARY KEY, node_id INTEGER, name TEXT, private_key_value TEXT);
            INSERT INTO wg_interfaces VALUES(9, 1, 'wg0', 'old-key');
            CREATE TABLE system_settings(key TEXT PRIMARY KEY, value TEXT);
            INSERT INTO system_settings VALUES('controller_version', '0.6.34');
            CREATE TABLE ipam_pools(id INTEGER PRIMARY KEY, name TEXT);
            INSERT INTO ipam_pools VALUES(3, 'retired data');
        """)


def test_preledger_upgrade_and_normal_restart_do_not_rewrite_records(runtime, monkeypatch):
    _seed_legacy(runtime)
    main.on_startup()
    backup = runtime.with_name(runtime.stem + database.UPGRADE_BACKUP_SUFFIX)
    assert stat.S_IMODE(backup.stat().st_mode) == 0o600
    assert startup.stored_version(backup) == "0.6.34"
    assert startup.stored_version(runtime) == CONTROLLER_VERSION
    assert migrations.schema_is_current(runtime)
    assert storage_migration.sqlite_storage_is_current(runtime)
    with closing(sqlite3.connect(backup)) as old:
        stored = old.execute("SELECT private_key_value FROM wg_interfaces").fetchone()[0]
        assert "old-key" not in stored and decrypt_text(stored) == "old-key"
        assert old.execute("SELECT name FROM ipam_pools").fetchone() == ("retired data",)
    with database.SessionLocal.begin() as db:
        assert db.get(models.Node, 1).endpoint_ips == ["2001:db8::1"]
        assert db.get(models.WireGuardInterface, 9).private_key_value == "old-key"
        db.get(models.Node, 1).endpoint_ips = []
        db.add(models.IntegrationApiKey(
            id=7, name="revoked", token_prefix="old", token_hash="hash", token_hint="hint",
            enabled=False, revoked_at=datetime(2025, 1, 1),
        ))

    def forbidden(*_args):
        pytest.fail("正常重启不应重做历史修复、加密转换或自动备份")

    monkeypatch.setattr(database, "backup_sqlite_database_for_upgrade", forbidden)
    monkeypatch.setattr(storage_migration, "protect_connection", forbidden)
    statements = []
    event.listen(database.engine, "before_cursor_execute", lambda _c, _cur, sql, *_: statements.append(sql))
    main.on_startup()
    assert not [s for s in statements if s.startswith(("UPDATE ", "DELETE ", "ALTER ", "INSERT "))]
    with database.SessionLocal() as db:
        assert db.get(models.Node, 1).endpoint_ips == []
        assert db.get(models.IntegrationApiKey, 7).revoked_at
    assert "target_changed_at" in {c["name"] for c in inspect(database.engine).get_columns("link_monitors")}


def test_failed_conversion_rolls_back_schema_and_deduplication_then_retries(runtime, monkeypatch):
    _seed_legacy(runtime)
    with closing(sqlite3.connect(runtime)) as db, db:
        db.execute("CREATE TABLE wg_peers (id INTEGER PRIMARY KEY, interface_id INTEGER)")
        db.execute("INSERT INTO wg_peers VALUES (10, 9), (11, 9)")
    original = storage_migration.protect_connection

    def interrupt(db):
        # 快照可成功转换，故障只发生在原库已经执行 DDL 和敏感列转换之后。
        count = original(db)
        if db.execute("PRAGMA database_list").fetchone()[2] == str(runtime):
            raise OSError("interrupted migration")
        return count

    with monkeypatch.context() as failure:
        failure.setattr(storage_migration, "protect_connection", interrupt)
        with pytest.raises(OSError, match="interrupted migration"):
            main.on_startup()
    assert not migrations.schema_is_current(runtime)
    assert startup.stored_version(runtime) == "0.6.34"
    with closing(sqlite3.connect(runtime)) as db:
        assert db.execute("SELECT COUNT(*) FROM wg_peers").fetchone() == (2,)
        assert db.execute("SELECT private_key_value FROM wg_interfaces").fetchone() == ("old-key",)
        assert "endpoint_ips" not in {r[1] for r in db.execute("PRAGMA table_info(nodes)")}
    main.on_startup()
    assert migrations.schema_is_current(runtime)
    with closing(sqlite3.connect(runtime.with_name(runtime.stem + database.UPGRADE_BACKUP_SUFFIX))) as db:
        assert db.execute("SELECT COUNT(*) FROM wg_peers").fetchone() == (2,)


@pytest.mark.parametrize("tamper", [
    "INSERT INTO link42_schema_revisions (revision, name) VALUES (999, 'next')",
    "UPDATE link42_schema_revisions SET name='other' WHERE revision=1",
    "DELETE FROM link42_schema_revisions WHERE revision=1",
])
def test_future_or_incomplete_schema_refuses_to_overwrite_backup(runtime, tamper):
    main.on_startup()
    with closing(sqlite3.connect(runtime)) as db, db:
        db.execute(tamper)
        db.execute("UPDATE system_settings SET value='future' WHERE key='controller_version'")
    backup = runtime.with_name(runtime.stem + database.UPGRADE_BACKUP_SUFFIX)
    backup.write_bytes(b"last good snapshot")
    with pytest.raises(RuntimeError, match="schema"):
        main.on_startup()
    assert startup.stored_version(runtime) == "future"
    assert backup.read_bytes() == b"last good snapshot"


def test_foreign_key_error_does_not_mark_upgrade_complete(runtime):
    with closing(sqlite3.connect(runtime)) as db, db:
        db.execute("CREATE TABLE nodes(id INTEGER PRIMARY KEY, name TEXT)")
        db.execute("CREATE TABLE wg_interfaces(id INTEGER PRIMARY KEY, node_id INTEGER REFERENCES nodes(id), name TEXT)")
        db.execute("INSERT INTO wg_interfaces VALUES(1, 500, 'missing-owner')")
    with pytest.raises(RuntimeError, match="foreign key check"):
        main.on_startup()
    assert not migrations.schema_is_current(runtime)
    with closing(sqlite3.connect(runtime)) as db:
        assert db.execute("SELECT node_id FROM wg_interfaces").fetchone() == (500,)


def test_concurrent_first_boot_and_lock_timeout(runtime, tmp_path):
    with startup.startup_lock(runtime):
        with pytest.raises(TimeoutError, match="another controller"):
            with startup.startup_lock(runtime, timeout=0):
                pytest.fail("second updater must not enter")
    with ThreadPoolExecutor(5) as pool:
        list(pool.map(lambda _: main.on_startup(), range(5)))
    with closing(sqlite3.connect(runtime)) as db:
        assert db.execute("SELECT COUNT(*) FROM link42_schema_revisions").fetchone() == (len(migrations.REVISIONS),)
        assert db.execute("PRAGMA quick_check").fetchone() == ("ok",)
        assert not db.execute("PRAGMA foreign_key_check").fetchall()
    assert stat.S_IMODE(runtime.stat().st_mode) == 0o600
    assert stat.S_IMODE((tmp_path / "private" / "initial-admin-password").stat().st_mode) == 0o600
    assert not list(runtime.parent.glob("*.previous-version.db"))


def test_duplicates_can_be_recovered_after_later_backup_rotation(runtime):
    _seed_legacy(runtime)
    with closing(sqlite3.connect(runtime)) as db, db:
        db.execute("CREATE TABLE wg_peers(id INTEGER PRIMARY KEY, interface_id INTEGER, preshared_key_value TEXT, note BLOB)")
        db.executemany(
            "INSERT INTO wg_peers VALUES (?, 9, ?, ?)",
            [(i, f"old-psk-{i}", b"\x00\x01") for i in range(1, 266)],
        )
    main.on_startup()
    with closing(sqlite3.connect(runtime)) as db:
        assert db.execute("SELECT id FROM wg_peers").fetchall() == [(1,)]
        rows = db.execute(
            "SELECT source_rowid, encrypted_record FROM link42_legacy_conflicts "
            "WHERE source_table = 'wg_peers' AND reason = 'multiple_peers' ORDER BY source_rowid"
        ).fetchall()
        assert len(rows) == 264
        for original_id, protected in rows:
            assert "old-psk" not in protected
            record = json.loads(decrypt_text(protected))
            assert record["id"] == original_id and record["preshared_key_value"] == f"old-psk-{original_id}"
            assert record["note"] == {"base64": "AAE="}
    rotated = database.backup_sqlite_database_for_upgrade()
    with closing(sqlite3.connect(rotated)) as snapshot:
        assert snapshot.execute("SELECT COUNT(*) FROM link42_legacy_conflicts").fetchone() == (264,)


@pytest.mark.parametrize("kind", ["unrelated", "newer"])
def test_wrong_database_path_and_downgrade_leave_source_and_backup_untouched(runtime, kind):
    with closing(sqlite3.connect(runtime)) as db, db:
        if kind == "unrelated":
            db.execute("CREATE TABLE independent_app (id INTEGER PRIMARY KEY)")
        else:
            db.execute("CREATE TABLE system_settings(key TEXT PRIMARY KEY, value TEXT)")
            db.execute("INSERT INTO system_settings VALUES('controller_version', '0.11.0')")
    backup = runtime.with_name(runtime.stem + database.UPGRADE_BACKUP_SUFFIX)
    backup.write_bytes(b"unchanged")
    before = runtime.read_bytes()
    with pytest.raises(RuntimeError, match="recognized Link42|newer controller"):
        main.on_startup()
    assert runtime.read_bytes() == before
    assert backup.read_bytes() == b"unchanged"


def test_legacy_generated_identifiers_avoid_existing_suffixes(runtime):
    _seed_legacy(runtime)
    with closing(sqlite3.connect(runtime)) as db, db:
        db.execute("CREATE TABLE integration_api_keys (id INTEGER PRIMARY KEY, token_prefix TEXT)")
        db.execute("INSERT INTO integration_api_keys VALUES(1, 'edge'), (2, 'edge'), (3, 'edge-2'), "
                   "(4, NULL), (5, 'legacy-4')")
    main.on_startup()
    with closing(sqlite3.connect(runtime)) as db:
        assert [row[0] for row in db.execute("SELECT token_prefix FROM integration_api_keys ORDER BY id")] == [
            "edge", "edge-2-1", "edge-2", "legacy-4-1", "legacy-4",
        ]


@pytest.mark.parametrize("ddl", [
    "CREATE TABLE nodes(id INTEGER PRIMARY KEY, name TEXT)",
    "CREATE TABLE system_settings(key TEXT PRIMARY KEY, value TEXT)",
    "CREATE TABLE agent_tasks(id INTEGER PRIMARY KEY, payload JSON)",
    "CREATE TABLE connections(id INTEGER PRIMARY KEY, name TEXT)",
    "CREATE TABLE system_settings(key TEXT PRIMARY KEY, value TEXT); "
    "INSERT INTO system_settings VALUES('controller_version','0.6.34'); "
    "CREATE TABLE nodes(id INTEGER PRIMARY KEY,name TEXT)",
])
def test_shared_table_names_are_not_proof_of_link42_ownership(runtime, monkeypatch, ddl):
    with closing(sqlite3.connect(runtime)) as db, db:
        db.executescript(ddl)
    backup = runtime.with_name(runtime.stem + database.UPGRADE_BACKUP_SUFFIX)
    backup.write_bytes(b"known-good")
    original = runtime.read_bytes()
    monkeypatch.setattr(startup, "load_master_key", lambda: pytest.fail("must not initialize master key"))
    with pytest.raises(RuntimeError, match="recognized Link42"):
        main.on_startup()
    assert not (runtime.parent.parent / "private").exists()
    assert runtime.read_bytes() == original and backup.read_bytes() == b"known-good"


@pytest.mark.parametrize("version", ["0.7.1-rc1", "beta", "9" * 300 + ".1.0"])
def test_unrecognized_version_cannot_be_silently_downgraded(runtime, version):
    _seed_legacy(runtime)
    with closing(sqlite3.connect(runtime)) as db, db:
        db.execute("UPDATE system_settings SET value=? WHERE key='controller_version'", (version,))
    before = runtime.read_bytes()
    with pytest.raises(RuntimeError, match="unknown controller version"):
        main.on_startup()
    assert runtime.read_bytes() == before and not runtime.with_name(runtime.stem + database.UPGRADE_BACKUP_SUFFIX).exists()


def test_broken_foreign_key_cannot_replace_previous_good_snapshot(runtime):
    with closing(sqlite3.connect(runtime)) as db, db:
        db.execute("CREATE TABLE nodes(id INTEGER PRIMARY KEY, name TEXT)")
        db.execute("CREATE TABLE wg_interfaces(id INTEGER PRIMARY KEY, node_id INTEGER REFERENCES nodes(id), name TEXT)")
        db.execute("INSERT INTO wg_interfaces VALUES(7, 500, 'missing-owner')")
    backup = runtime.with_name(runtime.stem + database.UPGRADE_BACKUP_SUFFIX)
    backup.write_bytes(b"good")
    original = runtime.read_bytes()
    for action in (main.on_startup, database.backup_sqlite_database_for_upgrade):
        with pytest.raises(RuntimeError, match="foreign key check"):
            action()
        assert backup.read_bytes() == b"good" and runtime.read_bytes() == original


@pytest.mark.parametrize(("key", "value"), [
    ("admin_username", "orphan"), ("admin_session_hash", "orphan"),
    ("admin_password_hash", ""), ("admin_password_hash", "not-a-valid-hash"),
    ("admin_password_hash", "$argon2id$v=19$m=1024,t=2,p=2$$"),
])
def test_damaged_credentials_do_not_replace_previous_backup_or_create_a_new_password(runtime, key, value):
    _seed_legacy(runtime)
    with closing(sqlite3.connect(runtime)) as db, db:
        db.execute("INSERT INTO system_settings VALUES(?, ?)", (key, value))
    backup = runtime.with_name(runtime.stem + database.UPGRADE_BACKUP_SUFFIX)
    backup.write_bytes(b"good")
    source = runtime.read_bytes()
    with pytest.raises(RuntimeError, match="incomplete administrator credentials"):
        main.on_startup()
    assert backup.read_bytes() == b"good" and source == runtime.read_bytes()
    assert not (runtime.parent.parent / "private").exists()


def test_reject_native_uri_before_opening_or_migrating_the_wrong_database(runtime, monkeypatch):
    uri_engine = create_engine(f"sqlite:///file:{runtime.parent}/secondary.db?mode=rwc&uri=true")
    monkeypatch.setattr(database, "engine", uri_engine)
    try:
        with pytest.raises(RuntimeError, match="SQLite URI mode"):
            main.on_startup()
        assert not list(runtime.parent.iterdir())
    finally:
        uri_engine.dispose()


def test_incomplete_publication_keeps_credentials_uncommitted(runtime, monkeypatch):
    observed = []

    def fail_sync(path):
        observed.append(path)
        raise OSError("directory sync failed")

    monkeypatch.setattr(main, "sync_directory", fail_sync)
    with pytest.raises(OSError, match="directory sync failed"):
        main.on_startup()
    assert observed == [runtime.parent.parent / "private"]
    with closing(sqlite3.connect(runtime)) as db:
        assert not db.execute("SELECT * FROM system_settings WHERE key='admin_password_hash'").fetchall()
