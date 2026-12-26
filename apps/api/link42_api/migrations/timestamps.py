"""修复早期 SQLite 表中缺失的创建和更新时间。"""

from sqlalchemy import Connection, MetaData

from .legacy_columns import COLUMNS


TIMESTAMP_FIELDS = {"created_at", "updated_at"}
TIMESTAMP_TABLES = {name for name, columns in COLUMNS.items() if TIMESTAMP_FIELDS <= columns.keys()}


def upgrade(connection: Connection, _metadata: MetaData, existing_tables: set[str]) -> None:
    """只处理已存在的旧表。优先沿用同一行的已知时间，不改写任何已记录的日期。"""

    execute = connection.exec_driver_sql
    for name in sorted(TIMESTAMP_TABLES & existing_tables):
        columns = {row[1]: row[3] for row in execute(f'PRAGMA table_info("{name}")')}
        if all(columns.get(field) for field in TIMESTAMP_FIELDS):
            continue  # 新建表的两个时间字段均为 NOT NULL，无需扫描。
        for field in sorted(TIMESTAMP_FIELDS - columns.keys()):
            execute(f'ALTER TABLE "{name}" ADD COLUMN "{field}" DATETIME')
        missing = "created_at IS NULL OR updated_at IS NULL"
        execute(
            f'UPDATE "{name}" SET '
            "created_at=COALESCE(created_at, updated_at, CURRENT_TIMESTAMP), "
            "updated_at=COALESCE(updated_at, created_at, CURRENT_TIMESTAMP) "
            f"WHERE {missing}"
        )
        if execute(f'SELECT 1 FROM "{name}" WHERE {missing} LIMIT 1').first():
            raise RuntimeError(f"missing Link42 timestamps after migration in {name}")
