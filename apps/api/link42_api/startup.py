"""主控启动的 SQLite 文件边界，保护旧库和上一次自动备份。"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import closing, contextmanager
import fcntl
import logging
import os
from pathlib import Path
import re
import sqlite3
import stat
import time

from sqlalchemy import Connection

from link42_common.version import CONTROLLER_VERSION

from . import database, models, storage_migration
from .migrations import schema_is_current, sqlite_connection
from .secret_store import encrypt_text, load_master_key
from .system_settings import SETTING_CONTROLLER_VERSION


logger = logging.getLogger("link42.api.startup")


@contextmanager
def startup_lock(path: Path, timeout: float = 120.0) -> Iterator[None]:
    """在同一挂载点串行完成校验、升级与凭据引导，进程退出时系统释放锁。"""

    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    lock = path.with_name(f".{path.name}.startup.lock")
    flags = os.O_CREAT | os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    descriptor = os.open(lock, flags, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise RuntimeError("Link42 startup lock must be a regular file")
        deadline = time.monotonic() + timeout
        while True:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise TimeoutError("another controller is still upgrading this database") from None
                time.sleep(0.05)
        yield
    finally:
        os.close(descriptor)


def stored_version(path: Path) -> str | None:
    """早期库没有设置表。其它读取错误不可当成首次安装处理。"""

    with closing(sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)) as db:
        tables = {row[0] for row in db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT GLOB 'sqlite_*'"
        )}
        if tables and not tables.intersection(models.Base.metadata.tables):
            raise RuntimeError("database contains no recognized Link42 tables")
        columns = {row[1] for row in db.execute("PRAGMA table_info(system_settings)")}
        if not {"key", "value"} <= columns:
            return None
        row = db.execute("SELECT value FROM system_settings WHERE key=?", (SETTING_CONTROLLER_VERSION,)).fetchone()
        return row[0] if row else None


def _store(connection: Connection, key: str, value: str) -> None:
    """将版本标记和迁移结果一起提交。"""

    connection.exec_driver_sql(
        "INSERT INTO system_settings (key, value, created_at, updated_at) VALUES (?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=CURRENT_TIMESTAMP",
        (key, value),
    )


def prepare_sqlite(path: Path) -> None:
    """先只读预检，成功后才生成新密钥、替换快照和进入原子迁移。"""

    if path.exists() and not path.is_file():
        raise RuntimeError("SQLite database must be a regular file")
    existing = path.is_file() and path.stat().st_size > 0
    schema_current = existing and schema_is_current(path)
    previous = stored_version(path) if existing else None
    if previous and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", previous):
        if tuple(map(int, previous.split("."))) > tuple(map(int, CONTROLLER_VERSION.split("."))):
            raise RuntimeError("database belongs to a newer controller. Restore a matching backup before downgrade")
    storage_current = existing and storage_migration.sqlite_storage_is_current(path)
    load_master_key()
    if not path.exists():
        # SQLite 默认权限受部署进程的 umask 影响，首次启动始终创建私有数据库。
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        os.close(descriptor)
    if schema_current and storage_current and previous == CONTROLLER_VERSION:
        database.init_db()
        return
    if existing:
        snapshot = database.backup_sqlite_database_for_upgrade()
        logger.info("升级前备份完成 path=%s version=%s", snapshot, previous)

    def finalize(connection: Connection) -> None:
        if not storage_current:
            changed = storage_migration.protect_connection(sqlite_connection(connection))
            logger.info("已转换敏感字段 count=%d", changed)
            _store(connection, storage_migration.STORAGE_SETTING, encrypt_text(storage_migration.STORAGE_REVISION))
        _store(connection, SETTING_CONTROLLER_VERSION, CONTROLLER_VERSION)

    database.init_db(finalize=finalize)
