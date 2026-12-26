"""旧节点沿用全局主控地址，不根据外部 IP 或历史下载地址猜测其配置。"""

from sqlalchemy import Connection, MetaData


def upgrade(connection: Connection, _metadata: MetaData, _existing_tables: set[str]) -> None:
    columns = {row[1] for row in connection.exec_driver_sql("PRAGMA table_info(nodes)")}
    if "agent_controller_url" not in columns:
        connection.exec_driver_sql("ALTER TABLE nodes ADD COLUMN agent_controller_url VARCHAR(255)")
