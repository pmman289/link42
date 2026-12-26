from __future__ import annotations

from collections.abc import Callable, Generator
from contextlib import closing, contextmanager
import logging
import os
from pathlib import Path
import sqlite3
import tempfile
import time

from sqlalchemy import Connection, create_engine, event, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from .config import settings
from .file_paths import sync_directory
from .migrations import migrate, sqlite_connection
from .storage_migration import protect_sqlite_sensitive_values


logger = logging.getLogger("link42.api.database")


# SQLAlchemy 连接参数，不同数据库后端可以在这里做少量兼容处理。
connect_args: dict[str, bool | float] = {}
if settings.database_url.startswith("sqlite"):
    # FastAPI 在线程中处理请求时，SQLite 需要关闭同线程限制。
    connect_args["check_same_thread"] = False
    # 写锁只短暂等待，避免数据库争用把 Agent 请求挂过在线窗口。
    connect_args["timeout"] = settings.sqlite_busy_timeout_ms / 1000

# 全局数据库引擎，由 FastAPI 请求生命周期复用。
engine = create_engine(settings.database_url, connect_args=connect_args, pool_pre_ping=True, hide_parameters=True)
# 请求级 Session 工厂；关闭 autoflush 可以让写入时机更明确，便于审阅。
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)

# 升级前数据库备份文件名；固定一个文件，避免长期运行后堆积备份。
UPGRADE_BACKUP_SUFFIX = ".previous-version.db"


class Base(DeclarativeBase):
    """所有 SQLAlchemy 模型的基类。"""


def purge_deleted_looking_glass_tokens(connection) -> None:
    """清理旧版本软删除遗留的 Looking Glass Token 和关联查询记录。"""

    connection.execute(
        text(
            """
            DELETE FROM looking_glass_queries
            WHERE api_key_id IN (
                SELECT id
                FROM integration_api_keys
                WHERE enabled = 0 AND revoked_at IS NOT NULL
            )
            """
        )
    )
    connection.execute(
        text(
            """
            DELETE FROM integration_api_keys
            WHERE enabled = 0 AND revoked_at IS NOT NULL
            """
        )
    )


@event.listens_for(engine, "connect")
def configure_sqlite_connection(dbapi_connection, _connection_record) -> None:
    """为 SQLite 连接设置并发读写相关参数。"""

    if engine.dialect.name != "sqlite":
        return
    cursor = dbapi_connection.cursor()
    try:
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute(f"PRAGMA busy_timeout={settings.sqlite_busy_timeout_ms}")
        cursor.execute("PRAGMA synchronous=NORMAL")
        try:
            cursor.execute("PRAGMA journal_mode=WAL")
        except sqlite3.OperationalError as exc:
            logger.warning("SQLite WAL 模式启用失败 error=%s", exc)
    finally:
        cursor.close()


def get_db() -> Generator[Session, None, None]:
    """为 FastAPI 依赖注入提供请求级数据库会话。"""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def ensure_sqlite_transaction(db: Session, *, immediate: bool = False) -> None:
    """让 SQLite 在跨表校验或保存点之前开启真实事务，已有事务沿用原锁。"""

    connection = db.connection()
    if connection.dialect.name == "sqlite" and not sqlite_connection(connection).in_transaction:
        connection.exec_driver_sql("BEGIN IMMEDIATE" if immediate else "BEGIN")


@contextmanager
def transaction_savepoint(db: Session) -> Generator[None, None, None]:
    """确保 SQLite 的首个 SAVEPOINT 也属于调用方事务。

    sqlite3 旧事务模式不会在 SELECT 或 SAVEPOINT 前自动 BEGIN。
    若任务是首次写入，直接释放最外层保存点会提前提交它，后续回滚无效。
    """

    ensure_sqlite_transaction(db)
    with db.begin_nested():
        yield


def init_db(*, finalize: Callable[[Connection], None] | None = None) -> None:
    """初始化数据库表结构。"""
    from . import models

    database_path = sqlite_database_path()
    if database_path is not None:
        database_path.parent.mkdir(parents=True, exist_ok=True)
    if engine.dialect.name == "sqlite":
        migrate(engine, models.Base.metadata, finalize=finalize)
    else:
        Base.metadata.create_all(bind=engine)


def sqlite_database_path() -> Path | None:
    """从 SQLAlchemy URL 中解析 SQLite 文件路径，内存库或非文件库返回空。"""

    if engine.dialect.name != "sqlite":
        return None
    if str(engine.url.query.get("uri", "false")).lower() not in {"0", "false", "off", "no"}:
        raise RuntimeError("use an ordinary SQLite file path; native SQLite URI mode is unsupported")
    database = engine.url.database
    if not database:
        return None
    if database == ":memory:":
        return None
    path = Path(database)
    if not path.is_absolute():
        path = Path.cwd() / path
    return path


def backup_sqlite_database_for_upgrade() -> Path | None:
    """在版本升级前备份 SQLite 数据库，并只保留一个升级备份。"""

    source = sqlite_database_path()
    if source is None or not source.exists():
        return None
    backup_path = source.with_name(f"{source.stem}{UPGRADE_BACKUP_SUFFIX}")
    # 临时文件保持 0600。迁移、关闭连接后再原子替换，失败时保留上次可用备份。
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{backup_path.name}-", dir=backup_path.parent
    )
    os.close(descriptor)
    temporary_path = Path(temporary_name)
    last_progress = time.monotonic()

    def check_progress(status: int, _remaining: int, _total: int) -> None:
        """SQLite backup 遇到忙锁会自行无限重试，限定无进展的等待时间。"""

        nonlocal last_progress
        if status not in {sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED}:
            last_progress = time.monotonic()
        elif time.monotonic() - last_progress >= settings.sqlite_busy_timeout_ms / 1000:
            raise TimeoutError("SQLite backup lock timeout")

    try:
        uri = f"{source.resolve().as_uri()}?mode=ro"
        with closing(sqlite3.connect(uri, uri=True)) as src, closing(sqlite3.connect(temporary_path)) as dst:
            src.backup(dst, pages=512, progress=check_progress, sleep=0.05)
            dst.execute("PRAGMA journal_mode=DELETE")
        protected_count = protect_sqlite_sensitive_values(temporary_path)
        with closing(sqlite3.connect(temporary_path)) as snapshot:
            if snapshot.execute("PRAGMA quick_check(1)").fetchone() != ("ok",):
                raise RuntimeError("SQLite upgrade backup integrity check failed")
            if snapshot.execute("PRAGMA foreign_key_check").fetchone():
                raise RuntimeError("SQLite upgrade backup foreign key check failed")
        with temporary_path.open("rb") as backup:
            os.fsync(backup.fileno())
        temporary_path.replace(backup_path)
        sync_directory(backup_path.parent)
        logger.info("升级备份已完成敏感字段迁移 count=%s", protected_count)
        return backup_path
    finally:
        temporary_path.unlink(missing_ok=True)


def protect_sensitive_database_values(backup_path: Path | None = None) -> int:
    """迁移当前 SQLite 数据库及升级备份，确保备份中也不保留敏感明文。"""

    source = sqlite_database_path()
    if source is None:
        return 0
    engine.dispose()
    changed = protect_sqlite_sensitive_values(source)
    if backup_path and backup_path.exists():
        changed += protect_sqlite_sensitive_values(backup_path)
    return changed


def ensure_sqlite_point_to_point_constraints() -> None:
    """保留旧版兼容入口，执行当前 SQLite 结构迁移。"""

    if engine.dialect.name == "sqlite":
        init_db()
