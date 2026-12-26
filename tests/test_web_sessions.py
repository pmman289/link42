"""会话有效期、并发登录和初始账号发布的回归测试。"""

import asyncio
import stat
import threading
import time

from fastapi import HTTPException, Request, Response
import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

from link42_api import main, web_sessions
from link42_api.database import Base
from link42_common.security import hash_token, verify_password


@pytest.fixture
def sessions(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{tmp_path / 'controller.db'}")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autoflush=False)
    monkeypatch.setattr(main, "SessionLocal", factory)
    monkeypatch.setattr("link42_api.database.SessionLocal", factory)
    monkeypatch.setattr(main.settings, "config_dir", str(tmp_path / "config"))
    monkeypatch.setattr(main.settings, "web_session_idle_seconds", 600)
    monkeypatch.setattr(main.settings, "web_session_absolute_seconds", 3600)
    yield factory
    engine.dispose()


def issue(sessions, token="current", *, age=1, idle=1):
    with sessions.begin() as db:
        main.set_setting(db, main.SETTING_ADMIN_SESSION_HASH, hash_token(token))
        main.set_setting(db, main.SETTING_ADMIN_SESSION_ISSUED_AT, str(time.time() - age))
        main.set_setting(db, main.SETTING_ADMIN_SESSION_LAST_USED_AT, str(time.time() - idle))


def request(token="current", *, bearer=None, method="GET"):
    headers = [(b"cookie", f"link42_session={token}".encode())]
    if bearer is not None:
        headers.append((b"authorization", f"Bearer {bearer}".encode()))
    return Request({
        "type": "http", "method": method, "path": "/api/nodes", "scheme": "https",
        "query_string": b"", "headers": headers, "server": ("link42.test", 443),
    })


def test_active_session_single_query_in_worker_thread(sessions):
    issue(sessions)
    calls = []
    thread = threading.get_ident()

    @event.listens_for(sessions.kw["bind"], "before_cursor_execute")
    def count_queries(_conn, _cursor, statement, *_args):
        calls.append((threading.get_ident(), statement))

    async def respond(_request):
        return Response(status_code=204)

    assert asyncio.run(main.require_api_authentication(request(), respond)).status_code == 204
    assert len(calls) == 1 and calls[0][0] != thread and calls[0][1].startswith("SELECT")
    assert asyncio.run(main.require_api_authentication(request(method="POST"), respond)).status_code == 403
    assert len(calls) == 1
    explicit = request("old", bearer="current", method="POST")
    assert asyncio.run(main.require_api_authentication(explicit, respond)).status_code == 204
    assert len(calls) == 2
    assert asyncio.run(main.require_api_authentication(request(bearer="old"), respond)).status_code == 401


@pytest.mark.parametrize("idle", [120, 800])
def test_late_request_does_not_refresh_or_revoke_a_new_login(sessions, monkeypatch, idle):
    issue(sessions, age=1000, idle=idle)
    original = web_sessions._session_snapshot
    replacement = {}

    def concurrent_login(db, token, *, lock=False):
        if lock:
            issue(sessions, "next")
            with sessions() as other:
                replacement.update(original(other, "next"))
        return original(db, token, lock=lock)

    with monkeypatch.context() as concurrent:
        concurrent.setattr(web_sessions, "_session_snapshot", concurrent_login)
        with sessions() as db, pytest.raises(HTTPException) as failure:
            main.require_web_session(request(), db)
    assert failure.value.status_code == 401
    with sessions() as db:
        assert replacement == original(db, "next")
        with pytest.raises(HTTPException):
            main.logout(request(), Response(), db)
    with sessions() as db:
        main.logout(request("next"), Response(), db)
        assert main.get_setting(db, main.SETTING_ADMIN_SESSION_HASH) == ""


@pytest.mark.parametrize("value", ["NaN", "inf", "-inf", "invalid"])
def test_invalid_session_time_requires_new_login(sessions, value):
    issue(sessions)
    with sessions.begin() as db:
        main.set_setting(db, main.SETTING_ADMIN_SESSION_ISSUED_AT, value)
    with sessions() as db, pytest.raises(HTTPException):
        main.require_web_session(request(), db)
    with sessions() as db:
        assert main.get_setting(db, main.SETTING_ADMIN_SESSION_HASH) == ""


def test_old_session_gets_timestamps_and_renews_only_idle_clock(sessions):
    with sessions.begin() as db:
        main.set_setting(db, main.SETTING_ADMIN_SESSION_HASH, hash_token("current"))
    with sessions() as db:
        main.require_web_session(request(), db)
        assert main.get_setting(db, main.SETTING_ADMIN_SESSION_ISSUED_AT)
        assert main.get_setting(db, main.SETTING_ADMIN_SESSION_LAST_USED_AT)
    issue(sessions, age=900, idle=120)
    with sessions() as db:
        issued = main.get_setting(db, main.SETTING_ADMIN_SESSION_ISSUED_AT)
        before = time.time()
        main.require_web_session(request(), db)
        assert main.get_setting(db, main.SETTING_ADMIN_SESSION_ISSUED_AT) == issued
        assert float(main.get_setting(db, main.SETTING_ADMIN_SESSION_LAST_USED_AT)) >= before


def test_unwritable_bootstrap_credentials_are_retried_at_next_startup(sessions, tmp_path, monkeypatch):
    config = tmp_path / "config"
    path = config / "initial-admin-password"

    def fail(_fd):
        raise OSError("disk full")

    with monkeypatch.context() as failure:
        failure.setattr(main.os, "fsync", fail)
        with pytest.raises(OSError, match="disk full"):
            main.ensure_admin_credentials()
    assert list(config.iterdir()) == []
    with sessions() as db:
        assert main.get_setting(db, main.SETTING_ADMIN_PASSWORD_HASH) is None
    main.ensure_admin_credentials()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    initial = path.read_text()
    fields = dict(line.split("=", 1) for line in initial.splitlines())
    with sessions() as db:
        assert fields["username"] == main.admin_username(db)
        assert verify_password(fields["password"], main.get_setting(db, main.SETTING_ADMIN_PASSWORD_HASH))
    main.ensure_admin_credentials()
    assert path.read_text() == initial


@pytest.mark.parametrize("legacy", [False, True])
@pytest.mark.parametrize("change", ["password", "username"])
def test_login_rechecks_credentials_after_concurrent_account_update(sessions, monkeypatch, legacy, change):
    from link42_api import schemas
    from link42_api.routes import account

    login = schemas.LoginRequest(username="operator", password="old-password")
    original = hash_token(login.password) if legacy else main.hash_password(login.password)
    replacement = main.hash_password("new-password")
    with sessions.begin() as db:
        main.set_setting(db, main.SETTING_ADMIN_USERNAME, login.username)
        main.set_setting(db, main.SETTING_ADMIN_PASSWORD_HASH, original)

    def verify_across_change(password, stored):
        valid = verify_password(password, stored)
        with sessions.begin() as other:
            if change == "username":
                main.set_setting(other, main.SETTING_ADMIN_USERNAME, "changed")
            else:
                main.set_setting(other, main.SETTING_ADMIN_PASSWORD_HASH, replacement)
            web_sessions.clear_web_session(other)
        return valid

    monkeypatch.setattr(account, "verify_password", verify_across_change)
    with sessions() as db, pytest.raises(HTTPException) as denied:
        main.login(login, db)
    assert denied.value.status_code == 401
    with sessions() as db:
        assert main.get_setting(db, main.SETTING_ADMIN_SESSION_HASH) == ""
        assert main.get_setting(db, main.SETTING_ADMIN_PASSWORD_HASH) == (original if change == "username" else replacement)
        assert main.admin_username(db) == ("changed" if change == "username" else login.username)


def test_new_login_during_settings_hash_does_not_get_revoked(sessions, monkeypatch):
    from link42_api import schemas
    from link42_api.routes import settings as settings_route

    issue(sessions)
    payload = schemas.ControllerSettingsUpdate(
        username="changed", controller_url="https://example.org", new_password="replacement-password",
    )

    def change_during_hash(_):
        issue(sessions, "replacement")
        return "uncommitted"

    monkeypatch.setattr(settings_route, "hash_password", change_during_hash)
    with sessions() as db, pytest.raises(HTTPException) as denied:
        settings_route.save_settings(payload, request(method="PATCH"), db)
    assert denied.value.status_code == 401
    with sessions() as db:
        main.require_web_session(request("replacement"), db)
        assert main.get_setting(db, main.SETTING_ADMIN_PASSWORD_HASH) is None
        assert main.get_setting(db, main.SETTING_CONTROLLER_URL) is None


@pytest.mark.parametrize(("issued", "last"), [(10, 9), (10, 11), (11, 11), (-1, 4)])
def test_invalid_session_clock_order_expires(sessions, monkeypatch, issued, last):
    issue(sessions)
    with sessions.begin() as db:
        main.set_setting(db, main.SETTING_ADMIN_SESSION_ISSUED_AT, str(issued))
        main.set_setting(db, main.SETTING_ADMIN_SESSION_LAST_USED_AT, str(last))
    monkeypatch.setattr(web_sessions.time, "time", lambda: 10)
    with sessions() as db, pytest.raises(HTTPException) as denied:
        main.require_web_session(request(), db)
    assert denied.value.status_code == 401


def test_active_short_session_renews_before_idle_timeout(sessions, monkeypatch):
    now = 1000.0
    monkeypatch.setattr(main.settings, "web_session_idle_seconds", 60)
    monkeypatch.setattr(web_sessions.time, "time", lambda: now)
    issue(sessions, age=0, idle=0)
    with sessions() as db:
        for _ in range(10):
            now += 20.1
            main.require_web_session(request(), db)
            assert float(main.get_setting(db, main.SETTING_ADMIN_SESSION_LAST_USED_AT)) == now
        now += 61
        with pytest.raises(HTTPException):
            main.require_web_session(request(), db)


@pytest.mark.parametrize("case", ["empty", "orphan_name", "orphan_session"])
def test_damaged_credential_rows_cannot_reopen_bootstrap(sessions, case, tmp_path):
    if case == "orphan_session":
        issue(sessions, "old-token")
    else:
        with sessions.begin() as db:
            if case == "empty":
                main.set_setting(db, main.SETTING_ADMIN_PASSWORD_HASH, "")
            else:
                main.set_setting(db, main.SETTING_ADMIN_USERNAME, "existing")
    with pytest.raises(RuntimeError, match="administrator credentials"):
        main.ensure_admin_credentials()
    assert not (tmp_path / "config" / "initial-admin-password").exists()


def test_concurrent_login_at_first_session_creation(sessions):
    from concurrent.futures import ThreadPoolExecutor
    from link42_api import schemas

    user = schemas.LoginRequest(username="operator", password="test-only")
    with sessions.begin() as db:
        main.set_setting(db, main.SETTING_ADMIN_USERNAME, user.username)
        main.set_setting(db, main.SETTING_ADMIN_PASSWORD_HASH, main.hash_password(user.password))

    def enter():
        with sessions() as db:
            return main.login(user, db).token

    with ThreadPoolExecutor(max_workers=3) as workers:
        tokens = list(workers.map(lambda _: enter(), range(3)))
    assert len(set(tokens)) == 3
    with sessions() as db:
        assert sum(hash_token(token) == main.get_setting(db, main.SETTING_ADMIN_SESSION_HASH) for token in tokens) == 1
