"""已删除连接的节点清理记录。旧任务不具备可靠的删除授权，不能反推并重放。"""

from sqlalchemy import Connection, MetaData


def upgrade(connection: Connection, metadata: MetaData, _existing_tables: set[str]) -> None:
    metadata.tables["connection_cleanups"].create(connection, checkfirst=True)
