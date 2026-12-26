"""早期非唯一数据的原行归档。仅旧库存在冲突时建表，不在常规读写路径执行。"""
from __future__ import annotations

import base64
import json
import logging

from sqlalchemy import Connection

from ..secret_store import encrypt_text


logger = logging.getLogger("link42.api.migrations")
ARCHIVE_TABLE = "link42_legacy_conflicts"


def _serializable(value: object) -> object:
    # SQLite 允许在历史文本列存放 BLOB。保留类型以便离线无损恢复。
    if isinstance(value, bytes):
        return {"base64": base64.b64encode(value).decode("ascii")}
    return value


def archive_and_remove(connection: Connection, table: str, condition: str, reason: str) -> None:
    """先归档，再移出活动表。调用方只传版本脚本中的固定表名和 SQL 条件。"""

    execute = connection.exec_driver_sql
    rows = execute(f'SELECT rowid, * FROM "{table}" WHERE {condition}')
    columns = tuple(rows.keys())[1:]
    count = 0
    while batch := rows.fetchmany(128):
        if not count:
            execute(
                f"CREATE TABLE IF NOT EXISTS {ARCHIVE_TABLE} ("
                "source_table TEXT NOT NULL, source_rowid INTEGER NOT NULL, reason TEXT NOT NULL, "
                "encrypted_record TEXT NOT NULL, archived_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, "
                "PRIMARY KEY(source_table, source_rowid))"
            )
        entries = []
        for row in batch:
            document = {name: _serializable(value) for name, value in zip(columns, row[1:], strict=True)}
            protected = encrypt_text(json.dumps(document, ensure_ascii=False, separators=(",", ":")))
            entries.append((table, row[0], reason, protected))
        execute(
            f"INSERT INTO {ARCHIVE_TABLE}(source_table, source_rowid, reason, encrypted_record) VALUES (?, ?, ?, ?)",
            entries,
        )
        count += len(entries)
    if count:
        removed = execute(f'DELETE FROM "{table}" WHERE {condition}')
        if removed.rowcount != count:
            raise RuntimeError(f"Link42 conflict archive count mismatch in {table}")
        logger.warning("旧版冲突行已加密归档 table=%s count=%d reason=%s", table, count, reason)
