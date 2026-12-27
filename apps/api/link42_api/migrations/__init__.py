"""有序、不可跳号的 SQLite 迁移。版本记录和实际结构在同一事务提交。"""

from __future__ import annotations

from collections.abc import Callable
from contextlib import closing
from pathlib import Path
import sqlite3

from sqlalchemy import Connection, Engine, MetaData

from . import cleanup, legacy, node_origin, operations, timestamps, upgrade_batches
from .validation import verify_structure


# 已发布版本只可追加。改名、跳号或遇到更新版本均应停止启动。
Rebuild = Callable[[Connection, MetaData, set[str]], None]
REVISIONS: tuple[tuple[str, Rebuild], ...] = (
    ("legacy_schema", legacy.upgrade),
    ("monitor_targets_and_tasks", operations.upgrade),
    ("legacy_timestamps", timestamps.upgrade),
    ("connection_cleanups", cleanup.upgrade),
    ("node_controller_url", node_origin.upgrade),
    ("agent_upgrade_batches", upgrade_batches.upgrade),
)
REVISION_TABLE = "link42_schema_revisions"


def sqlite_connection(connection: Connection) -> sqlite3.Connection:
    """取得可使用事务和备份 API 的原始 sqlite3 连接。"""

    driver = connection.connection.driver_connection
    if not isinstance(driver, sqlite3.Connection):
        raise RuntimeError("SQLite database driver is unavailable")
    return driver


def _revision_number(rows: list[tuple[int, str]]) -> int:
    """只有与本版本相符的连续前缀才可以安全升级。"""

    if len(rows) > len(REVISIONS):
        raise RuntimeError("database schema is newer than this controller")
    for number, (stored, name) in enumerate(rows, 1):
        if number != stored or name != REVISIONS[number - 1][0]:
            raise RuntimeError("unrecognized or incomplete Link42 schema history")
    return len(rows)


def _stored_revision(db: sqlite3.Connection) -> int:
    found = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (REVISION_TABLE,)).fetchone()
    if not found:
        return 0
    rows = db.execute(f"SELECT revision, name FROM {REVISION_TABLE} ORDER BY revision").fetchall()
    return _revision_number(rows)


def schema_is_current(path: Path) -> bool:
    """以只读方式在生成密钥或覆盖旧备份之前检查版本。"""

    with closing(sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)) as db:
        return _stored_revision(db) == len(REVISIONS)


def verify_existing_schema(db: sqlite3.Connection, metadata: MetaData) -> None:
    """在轮换备份前检查已纳入版本管理的结构，允许后续迁移补齐旧字段。"""

    current = _stored_revision(db)
    if current >= 2:
        verify_structure(
            db, metadata, allow_missing_timestamps=current < 3, allow_missing_cleanup=current < 4,
            allow_missing_node_url=current < 5, allow_missing_upgrade_batches=current < 6,
        )


def verify_schema(connection: Connection, metadata: MetaData, *, check_data: bool) -> None:
    """在迁移事务提交前核对结构，并在升级时验证页和外键。"""

    verify_structure(sqlite_connection(connection), metadata)
    if check_data:
        if connection.exec_driver_sql("PRAGMA quick_check(1)").scalar() != "ok":
            raise RuntimeError("SQLite integrity check failed")
        if connection.exec_driver_sql("PRAGMA foreign_key_check").first():
            raise RuntimeError("SQLite foreign key check failed")


def migrate(
    engine: Engine, metadata: MetaData, *, finalize: Callable[[Connection], None] | None = None,
) -> None:
    """在 SQLite 驱动的旧事务模式下也保证包括 DDL 在内的整体回滚。"""

    with engine.begin() as connection:
        if not sqlite_connection(connection).in_transaction:
            connection.exec_driver_sql("BEGIN IMMEDIATE")
        tables = set(connection.exec_driver_sql("SELECT name FROM sqlite_master WHERE type='table'").scalars())
        connection.exec_driver_sql(
            f"CREATE TABLE IF NOT EXISTS {REVISION_TABLE} ("
            "revision INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, "
            "applied_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP)"
        )
        rows = connection.exec_driver_sql(f"SELECT revision, name FROM {REVISION_TABLE} ORDER BY revision")
        current = _revision_number([(row[0], row[1]) for row in rows])
        for number, (name, upgrade) in enumerate(REVISIONS[current:], current + 1):
            upgrade(connection, metadata, tables)
            connection.exec_driver_sql(
                f"INSERT INTO {REVISION_TABLE} (revision, name) VALUES (?, ?)", (number, name),
            )
        if finalize:
            finalize(connection)
        verify_schema(connection, metadata, check_data=current < len(REVISIONS) or finalize is not None)
