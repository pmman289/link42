"""将无结构版本的 SQLite 库纳入 0.6.34 的数据约束。"""

from __future__ import annotations

from sqlalchemy import Connection, MetaData, UniqueConstraint

from .conflicts import archive_and_remove
from .legacy_columns import COLUMNS


def _add_missing_columns(connection: Connection, existing_tables: set[str]) -> None:
    """只升级已有表。新表由完整的 ORM 元数据创建，保留外键和服务端默认值。"""

    for table, columns in COLUMNS.items():
        if table not in existing_tables:
            continue
        present = {row[1] for row in connection.exec_driver_sql(f"PRAGMA table_info({table})")}
        for name, definition in columns.items():
            if name not in present:
                connection.exec_driver_sql(f'ALTER TABLE "{table}" ADD COLUMN "{name}" {definition}')


def _rename_duplicate_interfaces(connection: Connection) -> None:
    """保留同名接口，按原始 ID 生成稳定名称，兼容用户已使用的 legacy 后缀。"""

    rows = connection.exec_driver_sql(
        "SELECT id, node_id, name FROM wg_interfaces WHERE id NOT IN "
        "(SELECT MIN(id) FROM wg_interfaces GROUP BY node_id, name) ORDER BY id"
    ).all()
    for interface_id, node_id, name in rows:
        sequence = 0
        while True:
            suffix = f"-legacy-{interface_id}" + (f"-{sequence}" if sequence else "")
            candidate = str(name or "")[: 32 - len(suffix)] + suffix
            occupied = connection.exec_driver_sql(
                "SELECT 1 FROM wg_interfaces WHERE node_id IS ? AND name=? LIMIT 1",
                (node_id, candidate),
            ).first()
            if not occupied:
                break
            sequence += 1
        connection.exec_driver_sql("UPDATE wg_interfaces SET name=? WHERE id=?", (candidate, interface_id))


def _repair_endpoint_references(connection: Connection) -> None:
    """按原规则保留最早的端点与监测。用子查询避免旧库重复项超出 SQL 参数上限。"""

    execute = connection.exec_driver_sql
    endpoints = (
        "SELECT id FROM connection_endpoints WHERE id NOT IN "
        "(SELECT MIN(id) FROM connection_endpoints GROUP BY node_id, interface_name)"
    )
    execute("DROP INDEX IF EXISTS uq_link_monitor_sample_checked_at")
    conditions = [f"connection_endpoint_id IN ({endpoints})"]
    for column in ("interface_id", "connection_endpoint_id"):
        conditions.append(
            f"{column} IS NOT NULL AND id NOT IN (SELECT MIN(id) FROM link_monitors GROUP BY {column})"
        )
    for condition in conditions:
        if execute(f"SELECT 1 FROM link_monitors WHERE {condition} LIMIT 1").first():
            archive_and_remove(
                connection, "link_monitor_samples",
                f"monitor_id IN (SELECT id FROM link_monitors WHERE {condition})", "duplicate_monitor",
            )
            archive_and_remove(connection, "link_monitors", condition, "duplicate_monitor_or_endpoint")
    archive_and_remove(connection, "connection_endpoints", f"id IN ({endpoints})", "duplicate_interface")


def _repair_lookup_ids(connection: Connection) -> None:
    """补齐历史查询公开 ID 和令牌前缀，不将已吊销凭据与主动删除混同。"""

    execute = connection.exec_driver_sql
    for table, key in (("integration_api_keys", "token_prefix"), ("looking_glass_queries", "public_id")):
        conflicts = execute(
            f"SELECT id, {key} FROM {table} WHERE {key} IS NULL OR {key}='' OR "
            f"id NOT IN (SELECT MIN(id) FROM {table} GROUP BY {key}) ORDER BY id"
        ).all()
        for row_id, old in conflicts:
            # 旧库可能已有同名 legacy-<id> 或人工添加的后缀，逐个分配可用标识。
            base = f"{old or 'legacy'}-{row_id}"
            candidate = base
            counter = 0
            while execute(f"SELECT 1 FROM {table} WHERE {key}=? LIMIT 1", (candidate,)).first():
                counter += 1
                candidate = f"{base}-{counter}"
            execute(f"UPDATE {table} SET {key}=? WHERE id=?", (candidate, row_id))
    execute(
        "UPDATE looking_glass_queries SET status='expired', error_code='duplicate_recovered', "
        "error_message='duplicate active query recovered during database upgrade' "
        "WHERE status IN ('queued', 'running') AND id NOT IN ("
        "SELECT MIN(id) FROM looking_glass_queries WHERE status IN ('queued', 'running') "
        "GROUP BY api_key_id, node_id, request_fingerprint)"
    )


def _repair_records(connection: Connection) -> None:
    """沿用旧版冲突处理顺序。主控在进入此迁移之前制作完整的升级快照。"""

    execute = connection.exec_driver_sql
    execute("PRAGMA secure_delete=ON")
    _rename_duplicate_interfaces(connection)
    _repair_endpoint_references(connection)
    _repair_lookup_ids(connection)
    archive_and_remove(
        connection, "wg_peers", "id NOT IN (SELECT MIN(id) FROM wg_peers GROUP BY interface_id)",
        "multiple_peers",
    )
    archive_and_remove(
        connection, "import_candidates",
        "id IN (SELECT id FROM (SELECT id, row_number() OVER ("
        "PARTITION BY node_id, path ORDER BY imported DESC, id DESC) AS position FROM import_candidates"
        ") WHERE position > 1)", "duplicate_path",
    )
    archive_and_remove(
        connection, "import_candidates", "imported=0 AND EXISTS ("
        "SELECT 1 FROM wg_interfaces WHERE wg_interfaces.node_id=import_candidates.node_id "
        "AND wg_interfaces.name=import_candidates.interface_name)", "already_imported",
    )
    archive_and_remove(
        connection, "port_inventory_settings",
        "id NOT IN (SELECT MIN(id) FROM port_inventory_settings GROUP BY node_id)", "duplicate_node",
    )
    archive_and_remove(
        connection, "port_inventory_entries",
        "id NOT IN (SELECT MIN(id) FROM port_inventory_entries GROUP BY node_id, upper(protocol), port)",
        "duplicate_port",
    )
    execute("UPDATE port_inventory_entries SET protocol=upper(protocol) WHERE protocol<>upper(protocol)")
    archive_and_remove(
        connection, "system_settings", "rowid NOT IN (SELECT MIN(rowid) FROM system_settings GROUP BY key)",
        "duplicate_setting",
    )
    execute(
        "UPDATE nodes SET endpoint_ips=json_array(COALESCE(public_ip, management_ip, hostname)) "
        "WHERE (endpoint_ips IS NULL OR endpoint_ips='[]') AND COALESCE(public_ip, management_ip, hostname) IS NOT NULL"
    )


def _restore_indexes(connection: Connection, metadata: MetaData, existing_tables: set[str]) -> None:
    """create_all 不会修复旧表的索引。只为缺少约束的列创建新的唯一索引。"""

    execute = connection.exec_driver_sql
    for table_name in sorted(existing_tables & metadata.tables.keys()):
        table = metadata.tables[table_name]
        indexes = execute(f"PRAGMA index_list({table_name})").all()
        unique_keys = {
            tuple(row[0] for row in execute("SELECT name FROM pragma_index_info(?) ORDER BY seqno", (index[1],)))
            for index in indexes if index[2] and not index[4]
        }
        constraints = [
            (constraint.name, tuple(constraint.columns.keys()))
            for constraint in table.constraints if isinstance(constraint, UniqueConstraint)
        ]
        if table_name == "system_settings":
            constraints.append(("uq_system_settings_key", ("key",)))
        for name, columns in constraints:
            if columns in unique_keys:
                continue
            name = name or f"uq_{table_name}_{'_'.join(columns)}"
            execute(f"CREATE UNIQUE INDEX IF NOT EXISTS {name} ON {table_name} ({', '.join(columns)})")
        for index in sorted(table.indexes, key=lambda item: item.name or ""):
            if index.unique and tuple(index.columns.keys()) in unique_keys:
                continue
            index.create(connection, checkfirst=True)


def upgrade(connection: Connection, metadata: MetaData, existing_tables: set[str]) -> None:
    """一次性对齐已部署的早期表。空库没有需要转换的历史行。"""

    _add_missing_columns(connection, existing_tables)
    metadata.create_all(connection)
    if existing_tables.intersection(metadata.tables):
        _repair_records(connection)
        _restore_indexes(connection, metadata, existing_tables)
