"""在新版进程中升级 240c450 真实创建的临时库。入口见 docs/database-compatibility.md。"""

from __future__ import annotations

import base64
from datetime import datetime
from hashlib import sha256
import secrets
import stat

import pytest
from sqlalchemy import inspect, select

import legacy_database_baseline as old


def _check_rejected_keys(path, key, backup, monkeypatch):
    from link42_api import main, secret_store

    old.write_private(backup, secrets.token_bytes(32))
    before = [sha256(p.read_bytes()).digest() for p in (path, key, backup)]
    missing = key.with_name("missing.key")
    for reason in ("requires the original", "authentication failed"):
        secret_store.load_master_key.cache_clear()
        with monkeypatch.context() as fault:
            if reason == "requires the original":
                fault.setenv("LINK42_MASTER_KEY_FILE", str(missing))
            else:
                fault.setenv("LINK42_MASTER_KEY", base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())
            with pytest.raises(RuntimeError, match=reason):
                main.on_startup()
        assert not missing.exists()
        assert [sha256(p.read_bytes()).digest() for p in (path, key, backup)] == before
    secret_store.load_master_key.cache_clear()


def _interrupt_upgrade(path, backup, image, monkeypatch):
    """在 DDL 和版本标记均已可见、事务尚未提交的最后校验点注入中断。"""

    from link42_api import database, main, migrations, startup

    verify = migrations.verify_schema

    def interrupt(connection, metadata, *, check_data):
        verify(connection, metadata, check_data=check_data)
        assert check_data
        assert connection.exec_driver_sql(
            "SELECT value FROM system_settings WHERE key='controller_version'"
        ).scalar_one() == main.CONTROLLER_VERSION
        assert connection.exec_driver_sql(
            "SELECT COUNT(*) FROM link42_schema_revisions"
        ).scalar_one() == len(migrations.REVISIONS)
        raise OSError("test interrupted before commit")

    with monkeypatch.context() as fault:
        fault.setattr(migrations, "verify_schema", interrupt)
        with pytest.raises(OSError, match="test interrupted before commit"):
            main.on_startup()
    database.engine.dispose()
    assert old.logical_image(path) == old.logical_image(backup) == image
    assert startup.stored_version(path) == old.VERSION
    assert not migrations.schema_is_current(path)


def _check_encryption(db, path, backup, credentials):
    from link42_api import models

    private = list(db.scalars(select(models.WireGuardInterface.private_key_value)))
    psk = [value for value in db.scalars(select(models.WireGuardPeer.preshared_key_value)) if value]
    assert len(private) == 3 and all(private)
    assert len(psk) == 2 and len(set(psk)) == 1
    sensitive = [
        *private, *psk, credentials["middleware"],
        credentials["user"]["password"], credentials["web"], credentials["integration"],
        *(agent["token"] for agent in credentials["agents"]),
    ]
    for file in (path, backup):
        stored = file.read_bytes()
        if any(value.encode() in stored for value in sensitive):
            pytest.fail("数据库或自动快照中发现测试凭据明文")


def _check_queue(db, agents, now, monkeypatch):
    """沿用旧节点的身份和能力，领取升级前的任务，不执行任何节点操作。"""

    from link42_api import main, models, schemas
    from link42_api.routes import agent as agent_routes

    task = models.AgentTask
    pending = {
        item.id: (item.node_id, item.type, old.digest(item.payload))
        for item in db.scalars(select(task).where(task.status == "pending"))
    }
    assert len(pending) == 11
    # 以原请求仍有效的时刻核对 Looking Glass 授权，测试进程间隔不会使查询意外过期。
    with monkeypatch.context() as clock:
        clock.setattr(agent_routes, "utc_now", lambda: now)
        for index, agent in enumerate(agents):
            tasks = main.agent_poll(schemas.AgentPollRequest(**agent), db).tasks
            ready = {"gre.apply_config", "middleware.install"}
            if index == 0:
                ready.add("looking_glass.bird.route_lookup")
            assert {item.type for item in tasks} == ready
            for item in tasks:
                assert pending.pop(item.id) == (agent["node_id"], item.type, old.digest(item.payload))
                assert db.get(task, item.id).status == "running"
    assert all(db.get(task, task_id).status == "pending" for task_id in pending)


def test_upgrade_and_restart(tmp_path, monkeypatch):
    with old.isolated_database(tmp_path, monkeypatch, legacy=False) as (case, path, key):
        from link42_api import database, main, migrations, models, secret_store, startup, storage_migration

        original = old.unpack(case, "original", path, key)
        assert old.logical_image(path) == original["image"]
        backup = path.with_name(path.stem + ".previous-version.db")
        _check_rejected_keys(path, key, backup, monkeypatch)
        _interrupt_upgrade(path, backup, original["image"], monkeypatch)
        backup.rename(path.with_name("interrupted.previous-version.db"))

        main.on_startup()
        database.engine.dispose()
        assert stat.S_IMODE(backup.stat().st_mode) == 0o600
        assert old.logical_image(backup) == original["image"]
        assert startup.stored_version(backup) == old.VERSION
        assert startup.stored_version(path) == main.CONTROLLER_VERSION
        assert migrations.schema_is_current(path) and storage_migration.sqlite_storage_is_current(path)
        assert not (key.parent / "initial-admin-password").exists()
        upgraded = old.logical_image(path)
        snapshot = backup.stat()
        secret_store.load_master_key.cache_clear()
        main.on_startup()
        database.engine.dispose()
        assert old.logical_image(path) == upgraded
        assert (backup.stat().st_ino, backup.stat().st_mtime_ns) == (snapshot.st_ino, snapshot.st_mtime_ns)
        assert old.logical_image(backup) == original["image"]
        indexes = inspect(database.engine).get_indexes("agent_tasks")
        assert {"ix_agent_tasks_status_id", "ix_agent_tasks_plan"} <= {index["name"] for index in indexes}
        with database.SessionLocal() as db:
            assert list(db.scalars(select(models.LinkMonitor.target_changed_at))) == [None, None]
            now = datetime.fromisoformat(original["now"])
            migrated = old.business_state(db, now, monkeypatch)
            # 旧版两个目标均已启用，最后一条样本均成功。先断言新增语义，再逐项核对原始输出。
            for edge in migrated["topology"]["edges"]:
                summary = edge["local_monitor"]
                assert summary.pop("enabled") is True
                assert summary.pop("last_success") is True
            assert migrated == original["expected"]
            credentials = original["credentials"]
            _check_encryption(db, path, backup, credentials)
            old.verify_access(db, credentials)
            _check_queue(db, credentials["agents"], now, monkeypatch)
        old.pack(case, "backup", backup)
