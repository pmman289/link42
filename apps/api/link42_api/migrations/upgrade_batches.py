"""历史单节点任务没有整批授权，迁移只创建新表。"""

from sqlalchemy import Connection, MetaData


def upgrade(connection: Connection, metadata: MetaData, _existing_tables: set[str]) -> None:
    metadata.tables["agent_upgrade_batches"].create(connection, checkfirst=True)
