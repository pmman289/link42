"""SQLAlchemy 语句执行结果的统一边界。"""

from typing import Any

from sqlalchemy.engine import CursorResult, Result


def affected_rows(result: Result[Any]) -> int:
    """仅接受 UPDATE/DELETE 的游标结果。未知行数保留为 -1，禁止误判为写入成功。"""

    if not isinstance(result, CursorResult):
        raise TypeError("expected a SQLAlchemy cursor result for a write operation")
    return result.rowcount
