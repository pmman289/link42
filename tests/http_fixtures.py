"""主控路由和浏览器联测共用的临时数据库与模拟节点。"""

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from link42_api import database, main
from link42_common.security import hash_password
from link42_common.version import AGENT_PROTOCOL_VERSION, AGENT_VERSION


@pytest.fixture
def browser(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{tmp_path / 'test.db'}")
    factory = sessionmaker(bind=engine, autoflush=False)
    monkeypatch.setattr(database, "engine", engine)
    monkeypatch.setattr(database, "SessionLocal", factory)
    monkeypatch.setattr(main, "SessionLocal", factory)
    monkeypatch.setattr(main.settings, "database_url", str(engine.url))
    monkeypatch.setattr(main.settings, "config_dir", str(tmp_path / "config"))
    database.init_db()
    with factory.begin() as db:
        main.set_setting(db, main.SETTING_ADMIN_USERNAME, "operator")
        main.set_setting(db, main.SETTING_ADMIN_PASSWORD_HASH, hash_password("test-only"))
    app = FastAPI(
        routes=list(main.app.routes),
        middleware=main.app.user_middleware,
        exception_handlers=main.app.exception_handlers,
        lifespan=main.controller_lifespan,
    )
    try:
        with TestClient(app, base_url="https://testserver") as client:
            assert main.controller_version_in_database() == main.CONTROLLER_VERSION
            assert client.get("/api/nodes").status_code == 401
            result = client.post("/api/auth/login", json={"username": "operator", "password": "test-only"})
            assert result.status_code == 200
            assert client.get("/api/auth/me").json()["username"] == "operator"
            assert client.post("/api/nodes", json={}).status_code == 403
            client.headers["X-Link42-CSRF"] = "1"
            yield client
    finally:
        engine.dispose()


def register(browser, name="node", address="192.0.2.1", *, capabilities=()):
    created = browser.post("/api/nodes", json={"name": name, "endpoint_ips": [address]}).raise_for_status().json()
    assert created["agent_token"] not in browser.get("/api/nodes").text
    agent = {
        "node_id": created["node"]["id"], "token": created["agent_token"],
        "agent_version": AGENT_VERSION, "protocol_version": AGENT_PROTOCOL_VERSION,
        "capabilities": ["wireguard", "gre", "service:systemd", "middleware.install", "middleware.udp2raw", *capabilities],
        "platform": {"service_manager": "systemd"},
    }
    browser.post("/api/agent/register", json={**agent, "hostname": name}).raise_for_status()
    return agent
