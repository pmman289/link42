"""从 SQLite 实际的键、索引列及范围验证 ORM 的约束。启动时只读结构。"""

from __future__ import annotations

from dataclasses import dataclass
from itertools import groupby
import re
import sqlite3

from sqlalchemy import Index, MetaData, Table, UniqueConstraint
from sqlalchemy.dialects import sqlite
from sqlalchemy.schema import CreateIndex

from .timestamps import TIMESTAMP_FIELDS, TIMESTAMP_TABLES


@dataclass(frozen=True)
class _Index:
    columns: tuple[str | None, ...]
    unique: bool
    primary: bool
    partial: bool
    sql: str | None


def _indexes(db: sqlite3.Connection, table: str) -> dict[str, _Index]:
    # 同一张表的索引在一次查询中读取。表达式、不同排序规则不能冒充普通列。
    rows = db.execute(
        'SELECT l.name, l."unique", l.origin, l.partial, x.name, x.coll, m.sql '
        'FROM pragma_index_list(?) l CROSS JOIN pragma_index_xinfo(l.name) x '
        "LEFT JOIN sqlite_master m ON m.type='index' AND m.name=l.name "
        'WHERE x."key"=1 ORDER BY l.seq, x.seqno',
        (table,),
    )
    result = {}
    for name, entries in groupby(rows, key=lambda row: row[0]):
        fields = list(entries)
        _, unique, origin, partial, _, _, sql = fields[0]
        columns = tuple(row[4] if (row[5] or "").upper() == "BINARY" else None for row in fields)
        result[name] = _Index(columns, bool(unique), origin == "pk", bool(partial), sql)
    return result


def _ungroup(tokens: list[str]) -> list[str]:
    """仅去除完整表达式的外层括号。比较运算右侧的分组会改变含义，须保留。"""

    while tokens[:1] == ["("] and tokens[-1:] == [")"]:
        depth = 0
        for token in tokens[:-1]:
            depth += (token == "(") - (token == ")")
            if depth == 0:
                return tokens
        tokens = tokens[1:-1]
    return tokens


def _predicate(sql: str) -> tuple[tuple[str, ...], ...]:
    """只比较已发布的简单谓词。忽略标识符引号、空白和 AND 顺序，保留常量大小写。"""

    match = re.search(r"\bWHERE\b", sql, re.IGNORECASE)
    if not match:
        raise RuntimeError("missing Link42 schema partial index predicate")
    tokens = re.findall(r"""'(?:''|[^'])*'|"\w+"|`\w+`|\[\w+\]|\w+|\S""", sql[match.end():])
    normalized = [token if token.startswith("'") else token.strip('"`[]').lower() for token in tokens]
    terms: list[list[str]] = [[]]
    for token in _ungroup(normalized):
        if token == "and":
            terms.append([])
        else:
            terms[-1].append(token)
    return tuple(sorted(tuple(_ungroup(term)) for term in terms))


def _matches_index(expected: Index, indexes: dict[str, _Index]) -> bool:
    columns = tuple(expected.columns.keys())
    named = indexes.get(expected.name) if expected.name else None
    if named and named.columns != columns:
        return False
    candidates = [item for item in indexes.values() if item.columns == columns]
    if expected.dialect_options["sqlite"].get("where") is None:
        if named and (named.partial or (named.unique and not expected.unique)):
            return False
        return any(not item.partial and (item.unique or not expected.unique) for item in candidates)

    # 全局唯一不能代替只约束排队任务和活跃查询的索引，否则完成后无法再次请求。
    unique = [item for item in candidates if item.unique]
    if not unique or (named and not named.unique):
        return False
    wanted = _predicate(str(CreateIndex(expected).compile(dialect=sqlite.dialect())))
    for item in unique:
        if item.partial:
            if _predicate(item.sql or "") != wanted:
                return False
        elif expected.name not in {"uq_link_monitor_interface_id", "uq_link_monitor_connection_endpoint_id"}:
            # SQLite 允许多个 NULL。监测表的单列全局唯一约束与 IS NOT NULL 等效。
            return False
    return True


def _verify_indexes(table: Table, indexes: dict[str, _Index]) -> None:
    # 旧版曾创建普通 ix_* 加独立 UNIQUE；表级 UNIQUE 也可能只有 SQLite 自动分配的名称。
    unique = {item.columns for item in indexes.values() if item.unique and not item.partial}
    for constraint in table.constraints:
        if not isinstance(constraint, UniqueConstraint):
            continue
        columns = tuple(constraint.columns.keys())
        named = indexes.get(constraint.name) if isinstance(constraint.name, str) else None
        malformed = named and (not named.unique or named.partial or named.columns != columns)
        if columns not in unique or malformed:
            raise RuntimeError(f"invalid Link42 schema unique constraint in {table.name} ({', '.join(columns)})")
    for expected in table.indexes:
        if not _matches_index(expected, indexes):
            raise RuntimeError(f"invalid or missing Link42 schema index {expected.name} in {table.name}")


def verify_structure(
    db: sqlite3.Connection, metadata: MetaData, *,
    allow_missing_timestamps: bool = False, allow_missing_cleanup: bool = False,
    allow_missing_node_url: bool = False, allow_missing_upgrade_batches: bool = False,
) -> None:
    for name, table in metadata.tables.items():
        fields = {row[1]: row for row in db.execute(f'PRAGMA table_info("{name}")')}
        if allow_missing_cleanup and name == "connection_cleanups" and not fields:
            continue
        if allow_missing_upgrade_batches and name == "agent_upgrade_batches" and not fields:
            continue
        missing = set(table.columns.keys()) - fields.keys()
        if allow_missing_node_url and name == "nodes":
            missing.discard("agent_controller_url")
        if allow_missing_timestamps and name in TIMESTAMP_TABLES:
            missing -= TIMESTAMP_FIELDS
        if missing:
            raise RuntimeError(f"missing Link42 schema fields in {name}: {', '.join(sorted(missing))}")
        indexes = _indexes(db, name)
        keys = sorted((row[5], row[1]) for row in fields.values() if row[5])
        primary = tuple(column for _, column in keys)
        integer_id = (
            primary == ("id",) and fields["id"][2].upper() == "INTEGER"
            and not any(index.primary for index in indexes.values())
        )
        if name == "system_settings":
            # 早期设置表仅有 key 的唯一索引，ON CONFLICT(key) 和按 key 查找仍然有效。
            valid = (primary in {(), ("key",)} or integer_id) and any(
                index.unique and not index.partial and index.columns == ("key",) for index in indexes.values()
            )
        else:
            # ORM 插入依赖 SQLite 自动分配 id。INT PRIMARY KEY、复合键及 WITHOUT ROWID 均不等效。
            valid = primary == tuple(table.primary_key.columns.keys()) and integer_id
        if not valid:
            raise RuntimeError(f"invalid Link42 schema primary key in {name}")
        _verify_indexes(table, indexes)
