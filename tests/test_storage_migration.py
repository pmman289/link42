"""主控敏感字段与旧版 SQLite 升级兼容性。"""
from __future__ import annotations

from contextlib import closing
import json
from pathlib import Path
import sqlite3
import stat

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from link42_api import database, models
from link42_api.secret_store import ENCRYPTED_PREFIX, EncryptedJSON, decrypt_text, encrypt_text


def test_extra_configuration_roundtrip_and_migration_are_lossless(tmp_path):
    path = tmp_path / "current.db"
    engine = create_engine(f"sqlite:///{path}")
    database.Base.metadata.create_all(engine)
    password = f"{ENCRYPTED_PREFIX}literal-password"
    with Session(engine) as session:
        interface = models.WireGuardInterface(
            node=models.Node(name="one", agent_token_hash="hash"),
            name="wg0",
            extras={"middleware": {"udp2raw": {"password": password}}, "custom_config": "custom-secret"},
            pre_up=["pre-up-secret"],
            post_up=["post-up-secret"],
            pre_down=["pre-down-secret"],
            post_down=["post-down-secret"],
            peers=[models.WireGuardPeer(public_key="public", extras={"custom_config": "peer-secret"})],
        )
        session.add(interface)
        session.add(models.AgentTask(node=interface.node, type="test", payload={"interface_id": 7, "value": password}))
        session.commit()

    with closing(sqlite3.connect(path)) as raw:
        values = raw.execute(
            "SELECT extras, pre_up, post_up, pre_down, post_down FROM wg_interfaces"
        ).fetchone()
        peer = raw.execute("SELECT extras FROM wg_peers").fetchone()[0]
        task = raw.execute("SELECT payload FROM agent_tasks").fetchone()[0]
        for stored in (*values, peer, task):
            assert ENCRYPTED_PREFIX in stored
            assert "secret" not in stored
            assert "literal-password" not in stored
        assert json.loads(task)["interface_id"] == 7

    assert database.protect_sqlite_sensitive_values(path) == 0
    with Session(engine) as session:
        current = session.scalar(select(models.WireGuardInterface))
        assert current.extras["middleware"]["udp2raw"]["password"] == password
        assert current.interface_custom_config == "custom-secret"
        assert current.peers[0].peer_custom_config == "peer-secret"
        assert current.post_down == ["post-down-secret"]
        assert session.scalar(select(models.AgentTask)).payload["value"] == password
    engine.dispose()


def _create_old_database(path: Path, rows: int = 1):
    with closing(sqlite3.connect(path)) as connection, connection:
        connection.execute("CREATE TABLE wg_interfaces (id INTEGER PRIMARY KEY, extras JSON, post_up JSON)")
        connection.execute("CREATE TABLE wg_peers (id INTEGER PRIMARY KEY, extras JSON)")
        connection.execute("CREATE TABLE change_plans (id INTEGER PRIMARY KEY, diff TEXT, payload JSON)")
        connection.executemany(
            "INSERT INTO wg_interfaces VALUES (?, ?, ?)",
            (
                (i, json.dumps({"password": f"legacy-secret-{i}"}), json.dumps(["hook-secret"]))
                for i in range(rows)
            ),
        )
        connection.execute("INSERT INTO wg_peers VALUES (1, ?)", (json.dumps({"custom_config": "peer-secret"}),))
        connection.execute(
            "INSERT INTO change_plans VALUES (1, ?, ?)",
            ("+PrivateKey = legacy-secret", json.dumps({"node_id": 1, "config": "legacy-secret"})),
        )
        connection.execute("INSERT INTO change_plans VALUES (2, ?, '{}')", (json.dumps(encrypt_text("prior")),))
        connection.execute("INSERT INTO change_plans VALUES (3, 'null', '{}')")
        connection.execute("INSERT INTO change_plans VALUES (4, ?, '{}')", (encrypt_text("normal"),))


def test_legacy_values_and_quoted_diff_are_migrated_once(tmp_path):
    path = tmp_path / "legacy.db"
    _create_old_database(path, 519)
    assert database.protect_sqlite_sensitive_values(path) > 0
    assert database.protect_sqlite_sensitive_values(path) == 0
    with closing(sqlite3.connect(path)) as raw:
        diffs = [row[0] for row in raw.execute("SELECT diff FROM change_plans ORDER BY id")]
        assert all(value.startswith(ENCRYPTED_PREFIX) for value in diffs)
        assert [decrypt_text(value) for value in diffs] == ["+PrivateKey = legacy-secret", "prior", "null", "normal"]
        for table in ("wg_interfaces", "wg_peers", "change_plans"):
            for row in raw.execute(f"SELECT * FROM {table}"):
                assert "secret" not in str(row)

    engine = create_engine(f"sqlite:///{path}")
    with Session(engine) as session:
        extras = session.scalars(select(models.WireGuardInterface.extras).order_by(models.WireGuardInterface.id))
        assert [item["password"] for item in extras] == [f"legacy-secret-{i}" for i in range(519)]
        assert session.scalar(select(models.WireGuardInterface.post_up)) == ["hook-secret"]
        assert session.scalar(select(models.WireGuardPeer.extras)) == {"custom_config": "peer-secret"}
        assert session.scalar(select(models.ChangePlan.payload).where(models.ChangePlan.id == 1)) == {
            "node_id": 1, "config": "legacy-secret",
        }
    engine.dispose()


def test_backup_is_private_and_replaced_only_after_success(tmp_path, monkeypatch):
    path = tmp_path / "current.db"
    _create_old_database(path)
    path.chmod(0o644)
    monkeypatch.setattr(database, "sqlite_database_path", lambda: path)
    backup = database.backup_sqlite_database_for_upgrade()
    assert stat.S_IMODE(backup.stat().st_mode) == 0o600
    assert database.protect_sqlite_sensitive_values(backup) == 0
    with closing(sqlite3.connect(backup)) as raw:
        assert "legacy-secret" not in raw.execute("SELECT extras FROM wg_interfaces").fetchone()[0]
    with closing(sqlite3.connect(path)) as raw:
        assert "legacy-secret" in raw.execute("SELECT extras FROM wg_interfaces").fetchone()[0]
    contents = backup.read_bytes()

    def fail(_):
        raise RuntimeError("migration failed")

    monkeypatch.setattr(database, "protect_sqlite_sensitive_values", fail)
    with pytest.raises(RuntimeError, match="migration failed"):
        database.backup_sqlite_database_for_upgrade()
    assert backup.read_bytes() == contents
    assert set(tmp_path.iterdir()) == {path, backup}


@pytest.mark.parametrize("value", ["null", "123", "false", '{"a": 1}', f"{ENCRYPTED_PREFIX}literal"])
def test_string_values_remain_strings(value):
    assert decrypt_text(encrypt_text(value)) == value
    kind = EncryptedJSON()
    assert kind.process_result_value(kind.process_bind_param(value, None), None) == value
    assert kind.process_result_value(encrypt_text('{"old":true}'), None) == {"old": True}


def test_unquoted_legacy_text_in_json_column_is_still_readable(tmp_path):
    from link42_api.secret_store import EncryptedDocument

    path = tmp_path / "legacy-text.db"
    with closing(sqlite3.connect(path)) as raw, raw:
        raw.execute("CREATE TABLE wg_interfaces (id INTEGER PRIMARY KEY, extras JSON, post_up JSON)")
        raw.execute("INSERT INTO wg_interfaces VALUES (1, ?, ?)", (encrypt_text("old data"), "plain data"))
    assert database.protect_sqlite_sensitive_values(path) == 2
    assert database.protect_sqlite_sensitive_values(path) == 0
    with closing(sqlite3.connect(path)) as raw:
        values = raw.execute("SELECT extras, post_up FROM wg_interfaces").fetchone()
    kind = EncryptedDocument()
    assert [kind.process_result_value(json.loads(value), None) for value in values] == ["old data", "plain data"]


@pytest.fixture
def isolated_storage(tmp_path, monkeypatch):
    """使用临时主密钥、SQLite 文件和空的管理员初始化替身。"""

    from sqlalchemy.orm import sessionmaker
    from link42_api import main, secret_store

    path = tmp_path / "db with # spaces.db"
    key = tmp_path / "config" / "master.key"
    monkeypatch.delenv("LINK42_MASTER_KEY", raising=False)
    monkeypatch.setenv("LINK42_MASTER_KEY_FILE", str(key))
    secret_store.load_master_key.cache_clear()
    engine = create_engine(f"sqlite:///{path}")
    monkeypatch.setattr(database, "engine", engine)
    monkeypatch.setattr(main, "SessionLocal", sessionmaker(bind=engine, autoflush=False))
    monkeypatch.setattr(main, "ensure_admin_credentials", lambda: None)
    try:
        yield path, key
    finally:
        engine.dispose()
        secret_store.load_master_key.cache_clear()


@pytest.mark.parametrize("legacy", [True, False])
@pytest.mark.parametrize("missing", [True, False])
def test_startup_checks_existing_key_before_creating_keys_or_overwriting_backup(isolated_storage, legacy, missing):
    from link42_api import main, secret_store

    path, key = isolated_storage
    if legacy:
        with closing(sqlite3.connect(path)) as connection, connection:
            connection.execute("CREATE TABLE agent_tasks (id INTEGER PRIMARY KEY, payload JSON)")
            row = json.dumps({"items": [{"file": encrypt_text("existing document")}]})
            connection.execute("INSERT INTO agent_tasks VALUES (1, ?)", (row,))
    else:
        main.on_startup()
    backup = path.with_name(f"{path.stem}{database.UPGRADE_BACKUP_SUFFIX}")
    backup.write_bytes(b"earlier backup")
    original = path.read_bytes()
    key.unlink()
    if not missing:
        secret_store.create_master_key_file(key)
    secret_store.load_master_key.cache_clear()
    with pytest.raises(RuntimeError, match="original Link42 master key" if missing else "authentication failed"):
        main.on_startup()
    assert path.read_bytes() == original
    assert backup.read_bytes() == b"earlier backup"
    assert key.exists() is not missing


def test_restart_does_not_rescan_history_or_rewrite_backup(isolated_storage, monkeypatch):
    from link42_api import main, storage_migration

    path, _ = isolated_storage
    main.on_startup()
    assert storage_migration.sqlite_storage_is_current(path)

    def unexpected(*_args):
        raise AssertionError("normal restart should not inspect old payloads or replace the backup")

    monkeypatch.setattr(main, "protect_sensitive_database_values", unexpected)
    monkeypatch.setattr(storage_migration, "_existing_ciphertext", unexpected)
    monkeypatch.setattr(database, "backup_sqlite_database_for_upgrade", unexpected)
    main.on_startup()


def test_same_release_legacy_database_is_still_backed_up_before_conversion(isolated_storage):
    from link42_api import main, storage_migration
    from link42_common.version import CONTROLLER_VERSION

    path, key = isolated_storage
    database.init_db()
    with main.SessionLocal.begin() as db:
        main.set_setting(db, main.SETTING_CONTROLLER_VERSION, CONTROLLER_VERSION)
    assert not key.exists()
    main.on_startup()
    assert key.is_file()
    assert storage_migration.sqlite_storage_is_current(path)
    backup = path.with_name(f"{path.stem}{database.UPGRADE_BACKUP_SUFFIX}")
    assert backup.is_file()
    with closing(sqlite3.connect(backup)) as connection:
        assert not connection.execute(
            "SELECT value FROM system_settings WHERE key = ?", (storage_migration.STORAGE_SETTING,),
        ).fetchall()
