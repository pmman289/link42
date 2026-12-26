"""把旧版 SQLite 的敏感列转换到当前 ORM 使用的存储格式。"""
from __future__ import annotations

from collections.abc import Callable
from contextlib import closing
import json
from pathlib import Path
import sqlite3

from .secret_store import (
    ENCRYPTED_PREFIX,
    decrypt_text,
    encrypt_json_document,
    encrypt_text,
    protect_json_value,
    require_existing_master_key,
)


# 旧的任务结果可达数百 KiB，不能将整张表一次性载入内存。
BATCH_SIZE = 16
STORAGE_SETTING = "sensitive_storage_revision"
STORAGE_REVISION = "link42:protected-columns:1"


def _text(value: str) -> str:
    return value if value.startswith(ENCRYPTED_PREFIX) else encrypt_text(value)


def _plan_diff(value: str) -> str:
    """早期迁移把文本 diff 当成 JSON 列，给密文多套了一层引号。"""

    if value.startswith(f'"{ENCRYPTED_PREFIX}'):
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            pass
    return _text(value)


def _json(value: str, *, document: bool = False) -> str:
    try:
        parsed = json.loads(value)
    except json.JSONDecodeError:
        # 旧列也可能包含未加 JSON 引号的文本或整列密文。
        protected = value if value.startswith(ENCRYPTED_PREFIX) else encrypt_json_document(value)
        return json.dumps(protected, ensure_ascii=False)

    if isinstance(parsed, str):
        if parsed.startswith(ENCRYPTED_PREFIX):
            return value
        protected = encrypt_json_document(parsed)
    elif document:
        protected = encrypt_json_document(parsed) if parsed else parsed
    else:
        protected = protect_json_value(parsed, migrating=True)
    if protected == parsed:
        return value
    return json.dumps(protected, ensure_ascii=False, separators=(",", ":"))


def _document(value: str) -> str:
    return _json(value, document=True)


# 显式维护存储格式。查询任务需要保留数值 ID，配置扩展与脚本可整列加密。
SENSITIVE_COLUMNS: dict[str, dict[str, Callable[[str], str]]] = {
    "wg_interfaces": {
        "private_key_value": _text,
        "deployed_config": _text,
        "extras": _document,
        "pre_up": _document,
        "post_up": _document,
        "pre_down": _document,
        "post_down": _document,
    },
    "wg_peers": {"preshared_key_value": _text, "extras": _document},
    "import_candidates": {"parsed": _json},
    "change_plans": {"diff": _plan_diff, "payload": _json},
    "agent_tasks": {"payload": _json, "result": _json},
}


def _first_encrypted_value(value: object) -> str | None:
    """旧库的 JSON 对象可能只加密了叶子节点。"""

    if isinstance(value, str) and value.startswith(ENCRYPTED_PREFIX):
        return value
    if isinstance(value, (dict, list)):
        values = value.values() if isinstance(value, dict) else value
        for item in values:
            encrypted = _first_encrypted_value(item)
            if encrypted is not None:
                return encrypted
    return None


def _existing_ciphertext(connection: sqlite3.Connection) -> str | None:
    """首次升级时抽取已有密文，不把扩展对象中用户填写的字符串误作整列密文。"""

    for table, columns in SENSITIVE_COLUMNS.items():
        existing = {row[1] for row in connection.execute(f"PRAGMA table_info({table})")}
        for column, protect in columns.items():
            if column not in existing:
                continue
            rows = connection.execute(
                f"SELECT {column} FROM {table} WHERE instr({column}, ?) > 0", (ENCRYPTED_PREFIX,),
            )
            for (value,) in rows:
                if not isinstance(value, str):
                    continue
                if value.startswith(ENCRYPTED_PREFIX):
                    return value
                if protect is _text:
                    continue
                try:
                    parsed = json.loads(value)
                except json.JSONDecodeError:
                    continue
                if protect is _document and not isinstance(parsed, str):
                    continue
                encrypted = _first_encrypted_value(parsed)
                if encrypted is not None:
                    return encrypted
    return None


def sqlite_storage_is_current(path: Path) -> bool:
    """覆盖旧备份、迁移或生成新密钥之前先验证现有密钥。

    正常启动只解密版本标记。无标记的旧库用一份现有密文检验密钥，
    没有任何密文的旧库仍可自动初始化。
    """

    with closing(sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)) as connection:
        columns = {row[1] for row in connection.execute("PRAGMA table_info(system_settings)")}
        if {"key", "value"} <= columns:
            row = connection.execute("SELECT value FROM system_settings WHERE key = ?", (STORAGE_SETTING,)).fetchone()
            if row:
                require_existing_master_key()
                if not isinstance(row[0], str) or not row[0].startswith(ENCRYPTED_PREFIX):
                    raise RuntimeError("invalid Link42 storage revision")
                if decrypt_text(row[0]) != STORAGE_REVISION:
                    raise RuntimeError("unknown Link42 storage revision")
                return True
        sample = _existing_ciphertext(connection)
        if sample is not None:
            require_existing_master_key()
            decrypt_text(sample)
    return False


def _protect_column(
    connection: sqlite3.Connection, table: str, column: str, protect: Callable[[str], str]
) -> int:
    """用主键分页，兼容首条记录 ID 为零或负数的旧数据库。"""

    changed = 0
    last_id = None
    while True:
        after = "AND id > ?" if last_id is not None else ""
        parameters = (last_id, BATCH_SIZE) if last_id is not None else (BATCH_SIZE,)
        rows = connection.execute(
            f"SELECT id, {column} FROM {table} WHERE {column} IS NOT NULL {after} ORDER BY id LIMIT ?",
            parameters,
        ).fetchall()
        if not rows:
            return changed
        for row_id, value in rows:
            protected = protect(str(value))
            if protected != value:
                connection.execute(
                    f"UPDATE {table} SET {column} = ? WHERE id = ?", (protected, row_id)
                )
                changed += 1
        if len(rows) < BATCH_SIZE:
            return changed
        last_id = rows[-1][0]


def protect_connection(connection: sqlite3.Connection) -> int:
    """在调用者事务中保护敏感列，兼容缺表、缺列的历史库。"""

    changed = 0
    connection.execute("PRAGMA secure_delete=ON")
    node_columns = {row[1] for row in connection.execute("PRAGMA table_info(nodes)")}
    if "agent_token_value" in node_columns:
        changed += connection.execute(
            "UPDATE nodes SET agent_token_value = NULL WHERE agent_token_value IS NOT NULL"
        ).rowcount
    for table, columns in SENSITIVE_COLUMNS.items():
        existing = {row[1] for row in connection.execute(f"PRAGMA table_info({table})")}
        for column, protect in columns.items():
            if column in existing:
                changed += _protect_column(connection, table, column, protect)
    return changed


def protect_sqlite_sensitive_values(path: Path) -> int:
    """在独立事务中升级 SQLite 快照。"""

    with closing(sqlite3.connect(path)) as connection, connection:
        connection.execute("BEGIN IMMEDIATE")
        return protect_connection(connection)
