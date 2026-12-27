"""检查升级前后真实的 SQLite 键、必填时间和 API 序列化，所有数据仅在内存中。"""

from datetime import datetime
import sqlite3

from fastapi import Request, Response
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from link42_api import migrations, models, port_inventory, schemas
from link42_api.looking_glass_access import require_looking_glass_api_key
from link42_api.routes import integrations, looking_glass
from link42_common.time import utc_now


METADATA = models.Base.metadata


@pytest.fixture
def engine():
    instance = create_engine("sqlite:///:memory:")
    try:
        with instance.connect() as connection:
            connection.exec_driver_sql("PRAGMA foreign_keys=ON")
        yield instance
    finally:
        instance.dispose()


def test_revision_four_is_additive_and_never_restores_unconfirmed_deletion_intent(engine):
    migrations.migrate(engine, METADATA)
    with engine.begin() as connection:
        connection.exec_driver_sql("DROP TABLE connection_cleanups")
        connection.exec_driver_sql("DELETE FROM link42_schema_revisions WHERE revision >= 4")
        connection.execute(METADATA.tables["nodes"].insert().values(name="old", agent_token_hash="old"))
        connection.exec_driver_sql(
            "INSERT INTO agent_tasks(node_id, type, payload, queue, priority, status) "
            "VALUES (1, 'wireguard.delete_config', '{}', 'control', 100, 'failed')"
        )
        migrations.verify_existing_schema(migrations.sqlite_connection(connection), METADATA)
    migrations.migrate(engine, METADATA)
    with engine.begin() as connection:
        assert connection.exec_driver_sql("SELECT count(*) FROM connection_cleanups").scalar_one() == 0
        assert connection.exec_driver_sql("SELECT type, status FROM agent_tasks").one() == (
            "wireguard.delete_config", "failed",
        )
        connection.exec_driver_sql("DROP TABLE connection_cleanups")
        with pytest.raises(RuntimeError, match="missing Link42 schema fields in connection_cleanups"):
            migrations.verify_existing_schema(migrations.sqlite_connection(connection), METADATA)


def test_revision_five_inherits_the_controller_origin_and_checks_existing_schemas(engine):
    migrations.migrate(engine, METADATA)
    with engine.begin() as connection:
        connection.execute(METADATA.tables["nodes"].insert().values(name="existing", agent_token_hash="old"))
        connection.exec_driver_sql("DELETE FROM link42_schema_revisions WHERE revision >= 5")
        connection.exec_driver_sql("ALTER TABLE nodes DROP COLUMN agent_controller_url")
        migrations.verify_existing_schema(migrations.sqlite_connection(connection), METADATA)
    migrations.migrate(engine, METADATA)
    with engine.begin() as connection:
        assert connection.exec_driver_sql("SELECT name, agent_controller_url FROM nodes").one() == ("existing", None)
        connection.exec_driver_sql("ALTER TABLE nodes DROP COLUMN agent_controller_url")
        with pytest.raises(RuntimeError, match="missing Link42 schema fields in nodes: agent_controller_url"):
            migrations.verify_existing_schema(migrations.sqlite_connection(connection), METADATA)


def test_revision_six_preserves_single_upgrades_without_creating_a_batch(engine):
    migrations.migrate(engine, METADATA)
    with engine.begin() as connection:
        connection.exec_driver_sql("DROP TABLE agent_upgrade_batches")
        connection.exec_driver_sql("DELETE FROM link42_schema_revisions WHERE revision >= 6")
        connection.execute(METADATA.tables["nodes"].insert().values(name="existing", agent_token_hash="old"))
        connection.exec_driver_sql(
            "INSERT INTO agent_tasks(node_id, type, payload, queue, priority, status) "
            "VALUES (1, 'agent.self_upgrade', '{}', 'control', 100, 'pending')"
        )
        migrations.verify_existing_schema(migrations.sqlite_connection(connection), METADATA)
    migrations.migrate(engine, METADATA)
    with engine.begin() as connection:
        assert connection.exec_driver_sql("SELECT count(*) FROM agent_upgrade_batches").scalar_one() == 0
        assert connection.exec_driver_sql("SELECT type, status FROM agent_tasks").one() == (
            "agent.self_upgrade", "pending",
        )
        connection.exec_driver_sql("DROP TABLE agent_upgrade_batches")
        with pytest.raises(RuntimeError, match="missing Link42 schema fields in agent_upgrade_batches"):
            migrations.verify_existing_schema(migrations.sqlite_connection(connection), METADATA)


def _seed_legacy(engine, monkeypatch, revision):
    with engine.begin() as connection:
        migrations.sqlite_connection(connection).executescript("""
            CREATE TABLE nodes(id INTEGER PRIMARY KEY, name TEXT, agent_token_hash TEXT,
                               created_at DATETIME, updated_at DATETIME);
            INSERT INTO nodes VALUES (1, 'edge', 'hash', '2020-05-06 07:08:09.123456', '2022-01-01 02:00:00');
            CREATE TABLE integration_api_keys(id INTEGER PRIMARY KEY, token_prefix TEXT,
                                               scopes JSON, updated_at DATETIME);
            INSERT INTO integration_api_keys VALUES
                (1, 'old', '["looking_glass.bird.route"]', '2021-01-01 01:02:03.456789');
            CREATE TABLE looking_glass_queries(id INTEGER PRIMARY KEY, public_id TEXT, api_key_id INTEGER,
                                               node_id INTEGER, status TEXT, created_at DATETIME);
            INSERT INTO looking_glass_queries VALUES
                (1, 'old-query', 1, 1, 'succeeded', '2021-01-03 01:02:03.654321');
            CREATE TABLE port_inventory_entries(id INTEGER PRIMARY KEY, node_id INTEGER, protocol TEXT, port INTEGER);
            INSERT INTO port_inventory_entries VALUES (1, 1, 'udp', 51820);
            CREATE TABLE agent_tasks(id INTEGER PRIMARY KEY, node_id INTEGER, type TEXT);
            CREATE TABLE system_settings(key TEXT, value TEXT);
            INSERT INTO system_settings VALUES ('site_title', 'old');
        """)
    if revision:
        # 重现已经由早期 0.7.0 记账的库，不能依赖重跑第 1 步修复时间。
        with monkeypatch.context() as old:
            old.setattr(migrations, "REVISIONS", migrations.REVISIONS[:revision])
            migrations.migrate(engine, METADATA)
        with engine.begin() as connection:
            assert connection.exec_driver_sql("SELECT created_at FROM port_inventory_entries").scalar_one() is None
            connection.exec_driver_sql("ALTER TABLE integration_api_keys DROP COLUMN created_at")
            if revision == 1:
                connection.exec_driver_sql("ALTER TABLE link_monitors DROP COLUMN target_changed_at")
                connection.exec_driver_sql("DROP INDEX ix_agent_tasks_status_id")
                connection.exec_driver_sql("DROP INDEX ix_agent_tasks_plan")


@pytest.mark.parametrize("revision", [0, 1, 2])
def test_old_and_new_rows_serialize_after_timestamp_upgrade(engine, monkeypatch, revision):
    _seed_legacy(engine, monkeypatch, revision)
    with engine.connect() as connection:
        migrations.verify_existing_schema(migrations.sqlite_connection(connection), METADATA)
    migrations.migrate(engine, METADATA)
    with engine.connect() as connection:
        assert connection.exec_driver_sql("SELECT created_at, updated_at FROM nodes").one() == (
            "2020-05-06 07:08:09.123456", "2022-01-01 02:00:00",
        )
        assert connection.exec_driver_sql("SELECT created_at, updated_at FROM integration_api_keys").one() == (
            "2021-01-01 01:02:03.456789", "2021-01-01 01:02:03.456789",
        )
        assert connection.exec_driver_sql("SELECT created_at, updated_at FROM looking_glass_queries").one() == (
            "2021-01-03 01:02:03.654321", "2021-01-03 01:02:03.654321",
        )
        assert connection.exec_driver_sql(
            "SELECT revision, name FROM link42_schema_revisions ORDER BY revision"
        ).all() == [
            (1, "legacy_schema"), (2, "monitor_targets_and_tasks"), (3, "legacy_timestamps"),
            (4, "connection_cleanups"),
            (5, "node_controller_url"),
            (6, "agent_upgrade_batches"),
        ]

    with Session(engine) as db:
        prior, = integrations.list_looking_glass_tokens(db).items
        assert prior.created_at == prior.updated_at == datetime(2021, 1, 1, 1, 2, 3, 456789)
        query = looking_glass.get_looking_glass_query("old-query", db.get(models.IntegrationApiKey, 1), db)
        assert query.created_at == datetime(2021, 1, 3, 1, 2, 3, 654321)
        assert isinstance(query.model_dump(mode="json")["created_at"], int)
        entry, = port_inventory.get_port_inventory(1, db=db).entries
        assert entry.created_at == entry.updated_at and entry.protocol == "UDP"
        setting = db.get(models.SystemSetting, "site_title")
        assert setting.value == "old" and isinstance(setting.created_at, datetime)

        node = db.get(models.Node, 1)
        node.status = "online"
        node.last_seen_at = utc_now()
        node.agent_capabilities = ["looking_glass.bird.route_lookup"]
        db.commit()
        token = integrations.create_looking_glass_token(schemas.IntegrationApiTokenCreate(
            name="test", scopes=["looking_glass.bird.route"],
        ), db)
        assert token.created_at == token.updated_at
        request = Request({"type": "http", "headers": [(b"authorization", f"Bearer {token.token}".encode())]})
        key = require_looking_glass_api_key(request, db)
        result = looking_glass.submit_looking_glass_bird_route_lookup(
            "node_1", schemas.LookingGlassRouteLookupRequest(ip="2001:db8::7"), Response(), key, db,
        )
        assert result.status == "queued" and isinstance(result.model_dump(mode="json")["created_at"], int)
        added = port_inventory.create_port_inventory_entry(
            1, schemas.PortInventoryEntryCreate(protocol="tcp", port=443), db,
        )
        assert added.created_at == added.updated_at
        assert len(port_inventory.get_port_inventory(1, db=db).entries) == 2

    migrations.migrate(engine, METADATA)
    with engine.connect() as connection:
        for table in ("integration_api_keys", "looking_glass_queries", "port_inventory_entries", "agent_tasks"):
            assert not connection.exec_driver_sql(
                f"SELECT id FROM {table} WHERE created_at IS NULL OR updated_at IS NULL"
            ).all()


@pytest.mark.parametrize(("name", "replacement"), [
    ("ix_nodes_name", "CREATE INDEX ix_nodes_name ON nodes(name)"),
    ("ix_nodes_name", "CREATE UNIQUE INDEX ix_nodes_name ON nodes(status)"),
    ("ix_nodes_name", "CREATE UNIQUE INDEX ix_nodes_name ON nodes(lower(name))"),
    ("ix_nodes_name", "CREATE UNIQUE INDEX ix_nodes_name ON nodes(name) WHERE name IS NOT NULL"),
    ("uq_import_candidate_path", None),
    ("uq_agent_tasks_pending_dedup_key", "CREATE UNIQUE INDEX uq_agent_tasks_pending_dedup_key ON agent_tasks(dedup_key)"),
    ("uq_agent_tasks_pending_dedup_key", "CREATE UNIQUE INDEX uq_agent_tasks_pending_dedup_key "
     "ON agent_tasks(dedup_key) WHERE status='PENDING' AND dedup_key IS NOT NULL"),
    ("uq_agent_tasks_pending_dedup_key", "CREATE UNIQUE INDEX uq_agent_tasks_pending_dedup_key "
     "ON agent_tasks(dedup_key) WHERE status=('pending' AND dedup_key IS NOT NULL)"),
    ("uq_looking_glass_active_fingerprint", "CREATE UNIQUE INDEX uq_looking_glass_active_fingerprint "
     "ON looking_glass_queries(api_key_id, node_id, request_fingerprint) WHERE status IN ('queued','failed')"),
    ("uq_link_monitor_interface_id", "CREATE UNIQUE INDEX uq_link_monitor_interface_id "
     "ON link_monitors(interface_id) WHERE interface_id IS NULL"),
    ("ix_agent_tasks_plan", "CREATE INDEX ix_agent_tasks_plan ON agent_tasks(id, change_plan_id)"),
    ("ix_agent_tasks_node_id", "CREATE UNIQUE INDEX ix_agent_tasks_node_id ON agent_tasks(node_id)"),
])
def test_wrong_or_missing_index_is_rejected_even_with_a_complete_ledger(engine, name, replacement):
    migrations.migrate(engine, METADATA)
    with engine.begin() as connection:
        connection.exec_driver_sql(f"DROP INDEX {name}")
        if replacement:
            connection.exec_driver_sql(replacement)
    with engine.connect() as connection, pytest.raises(RuntimeError, match=name):
        migrations.verify_existing_schema(migrations.sqlite_connection(connection), METADATA)
    with pytest.raises(RuntimeError, match=name):
        migrations.migrate(engine, METADATA)


@pytest.mark.parametrize("definition", [
    "id INTEGER UNIQUE, name TEXT",
    "id INT PRIMARY KEY, name TEXT",
    "id INTEGER PRIMARY KEY DESC, name TEXT",
    "id INTEGER, name TEXT, PRIMARY KEY(id, name)",
])
def test_legacy_identity_must_allow_automatic_integer_ids(engine, definition):
    with engine.begin() as connection:
        connection.exec_driver_sql(f"CREATE TABLE nodes({definition})")
        connection.exec_driver_sql("INSERT INTO nodes VALUES(1, 'preserve')")
    with pytest.raises(RuntimeError, match="primary key in nodes"):
        migrations.migrate(engine, METADATA)
    with engine.connect() as connection:
        assert connection.exec_driver_sql("SELECT * FROM nodes").all() == [(1, "preserve")]


def test_malformed_legacy_unique_index_rolls_back_conflict_archive_and_schema(engine):
    with engine.begin() as connection:
        connection.exec_driver_sql("CREATE TABLE wg_peers(id INTEGER PRIMARY KEY, interface_id INTEGER)")
        connection.exec_driver_sql("INSERT INTO wg_peers VALUES(1, 7), (2, 7)")
        connection.exec_driver_sql("CREATE INDEX uq_wg_peer_interface_id ON wg_peers(interface_id)")
    with pytest.raises(RuntimeError, match="unique constraint in wg_peers"):
        migrations.migrate(engine, METADATA)
    with engine.connect() as connection:
        assert connection.exec_driver_sql("SELECT * FROM wg_peers ORDER BY id").all() == [(1, 7), (2, 7)]
        assert connection.exec_driver_sql("SELECT name FROM sqlite_master WHERE type='table'").all() == [("wg_peers",)]


def test_historical_equivalent_indexes_are_accepted_without_business_table_reads(engine):
    migrations.migrate(engine, METADATA)
    with engine.begin() as connection:
        migrations.sqlite_connection(connection).executescript("""
            DROP INDEX ix_integration_api_keys_token_prefix;
            CREATE INDEX ix_integration_api_keys_token_prefix ON integration_api_keys(token_prefix);
            CREATE UNIQUE INDEX uq_integration_api_keys_token_prefix ON integration_api_keys(token_prefix);
            DROP INDEX uq_link_monitor_interface_id;
            CREATE UNIQUE INDEX uq_link_monitor_interface_id ON link_monitors(interface_id);
            DROP INDEX uq_agent_tasks_pending_dedup_key;
            CREATE UNIQUE INDEX uq_agent_tasks_pending_dedup_key ON agent_tasks(dedup_key)
                WHERE ("dedup_key" IS NOT NULL) AND (status='pending');
        """)

    def prohibit_business_reads(action, table, *args):
        if action == sqlite3.SQLITE_READ and table in METADATA.tables:
            return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK

    with engine.connect() as connection:
        raw = migrations.sqlite_connection(connection)
        raw.set_authorizer(prohibit_business_reads)
        try:
            migrations.verify_existing_schema(raw, METADATA)
            migrations.verify_schema(connection, METADATA, check_data=False)
        finally:
            raw.set_authorizer(None)


def test_v2_preflight_refuses_lost_constraints_before_the_timestamp_upgrade(engine, monkeypatch):
    _seed_legacy(engine, monkeypatch, 2)
    with engine.begin() as connection:
        connection.exec_driver_sql("DROP INDEX uq_port_inventory_node_protocol_port")
    with engine.connect() as connection:
        with pytest.raises(RuntimeError, match="unique constraint in port_inventory_entries"):
            migrations.verify_existing_schema(migrations.sqlite_connection(connection), METADATA)
        assert connection.exec_driver_sql("SELECT MAX(revision) FROM link42_schema_revisions").scalar_one() == 2
        assert connection.exec_driver_sql("SELECT port FROM port_inventory_entries").all() == [(51820,)]


def test_legacy_trigger_cannot_silently_skip_repairs_and_advance_the_ledger(engine, monkeypatch):
    _seed_legacy(engine, monkeypatch, 2)
    with engine.begin() as connection:
        connection.exec_driver_sql(
            "CREATE TRIGGER no_dates BEFORE UPDATE OF created_at ON port_inventory_entries "
            "BEGIN SELECT RAISE(IGNORE); END"
        )
    with pytest.raises(RuntimeError, match="missing Link42 timestamps"):
        migrations.migrate(engine, METADATA)
    with engine.connect() as connection:
        assert connection.exec_driver_sql("SELECT MAX(revision) FROM link42_schema_revisions").scalar_one() == 2
        assert "created_at" not in {row[1] for row in connection.exec_driver_sql("PRAGMA table_info(integration_api_keys)")}
        assert connection.exec_driver_sql("SELECT port, created_at FROM port_inventory_entries").all() == [(51820, None)]
