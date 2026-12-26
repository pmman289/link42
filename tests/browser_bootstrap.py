"""从空目录启动安装后的主控，验证回环浏览器首次登录、改密和再次启动。"""

from __future__ import annotations

import os
from pathlib import Path
import secrets
import stat
import sys

import pytest
from playwright.sync_api import expect
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

from browser_workflows import engine as engine, serve_panel
from link42_api import database, main


@pytest.fixture
def installation(monkeypatch, tmp_path):
    root = Path(__file__).resolve().parents[1]
    web = root / "apps/web/dist"
    assert (web / "index.html").is_file(), "先构建 Web"
    if os.environ.get("LINK42_TEST_DISTRIBUTION") == "1":
        assert Path(main.__file__).resolve().is_relative_to(Path(sys.prefix).resolve())
    config = tmp_path / "config"
    url = f"sqlite:///{tmp_path}/data/link42.db"
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("LINK42_MASTER_KEY", raising=False)
    monkeypatch.delenv("LINK42_MASTER_KEY_FILE", raising=False)
    for setting, value in {
        "database_url": url, "config_dir": str(config), "install_asset_dir": str(root), "web_dist_dir": str(web),
    }.items():
        monkeypatch.setattr(main.settings, setting, value)
        monkeypatch.setenv(f"LINK42_{setting.upper()}", value)
    local = create_engine(url, connect_args=database.connect_args, pool_pre_ping=True, hide_parameters=True)
    event.listen(local, "connect", database.configure_sqlite_connection)
    session = sessionmaker(bind=local, autoflush=False)
    monkeypatch.setattr(database, "engine", local)
    monkeypatch.setattr(database, "SessionLocal", session)
    monkeypatch.setattr(main, "SessionLocal", session)
    main.load_master_key.cache_clear()
    try:
        yield config
    finally:
        local.dispose()
        main.load_master_key.cache_clear()


def login(page, username, password):
    page.get_by_label("用户名", exact=True).fill(username)
    page.get_by_label("密码", exact=True).fill(password)
    with page.expect_response("**/api/auth/login") as response:
        page.get_by_role("button", name="登录", exact=True).click()
    return response.value.status


def test_clean_install_and_restart(installation, engine):
    credentials = installation / "initial-admin-password"
    key = installation / "master.key"
    assert not installation.exists()
    new_password = secrets.token_urlsafe(20)
    failures: list[str] = []
    for first in (True, False):
        with serve_panel(main.create_app(), lifespan="on") as origin:
            page = engine.new_page(locale="zh-CN", service_workers="block")
            page.on("pageerror", lambda error: failures.append(error.name))
            page.route(lambda url: not url.startswith(origin + "/"), lambda route: route.abort())
            page.set_default_timeout(15000)
            try:
                page.goto(origin)
                expect(page.locator("#login-user")).to_be_visible()
                assert page.request.get(origin + "/api/ready").json() == {"status": "ready"}
                assert page.request.get(origin + "/api/metrics").status == 401
                assert page.request.get(origin + "/sh/link42-agent.sh").headers["content-type"].startswith("text/plain")
                assert stat.S_IMODE(key.stat().st_mode) == 0o600
                if first:
                    assert stat.S_IMODE(credentials.stat().st_mode) == 0o600
                    saved = dict(line.split("=", 1) for line in credentials.read_text().splitlines())
                    assert login(page, saved["username"], "invalid-test-login") == 401
                    expect(page.locator("#login-error")).to_be_visible()
                    assert login(page, **saved) == 200
                    page.get_by_text("接入第一个节点", exact=True).wait_for()
                    page.get_by_role("button", name="设置", exact=True).click()
                    page.locator("[name=controller_url]").fill("https://console.example.org")
                    page.locator("[name=site_title]").fill("三站互联")
                    page.locator("[name=username]").fill("operator-new")
                    page.locator("[name=new_password]").fill(new_password)
                    page.get_by_role("button", name="保存设置", exact=True).click()
                    expect(page.locator("#login-user")).to_be_visible()
                    assert not credentials.exists()
                    assert page.request.get(origin + "/api/nodes").status == 401
                    assert login(page, "operator-new", saved["password"]) == 401
                    assert saved["password"] not in page.locator("#login-error").inner_text()
                else:
                    expect(page).to_have_title("三站互联")
                    assert not credentials.exists()
                assert login(page, "operator-new", new_password) == 200
                expect(page.get_by_text("接入第一个节点", exact=True)).to_be_visible()
                assert page.request.get(origin + "/api/settings").json()["controller_url"] == "https://console.example.org"
                assert page.request.get(origin + "/api/metrics").status == 200
                assert page.request.get(origin + "/api/tasks").json()["items"] == []
                assert new_password not in page.evaluate("JSON.stringify([localStorage, sessionStorage, history.state])")
            finally:
                page.context.close()
        assert database.engine.pool.checkedout() == 0
        main.load_master_key.cache_clear()
    assert not failures
