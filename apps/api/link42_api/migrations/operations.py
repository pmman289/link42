"""为监测目标变更和任务中心增加可空时间边界和查询索引。"""

from sqlalchemy import Connection, MetaData


def upgrade(connection: Connection, metadata: MetaData, _existing_tables: set[str]) -> None:
    """旧目标的样本原样保留，第一次变更目标前无需设置边界。"""

    columns = {row[1] for row in connection.exec_driver_sql("PRAGMA table_info(link_monitors)")}
    if "target_changed_at" not in columns:
        connection.exec_driver_sql("ALTER TABLE link_monitors ADD COLUMN target_changed_at DATETIME")
    for index in metadata.tables["agent_tasks"].indexes:
        if index.name in {"ix_agent_tasks_status_id", "ix_agent_tasks_plan"}:
            index.create(connection, checkfirst=True)
