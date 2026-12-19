"""主控数据库和 Agent 协议使用不带时区标记的 UTC 时间。"""

from datetime import datetime, timezone


def utc_now() -> datetime:
    """保持与历史 SQLite DATETIME 及旧版 Agent 的时间表示兼容。"""

    return datetime.now(timezone.utc).replace(tzinfo=None)
