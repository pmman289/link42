"""主控可观测性、只读任务中心与原始 HTTP 契约。"""
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
import io
import json
import logging
from pathlib import Path
import re

from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import event
from sqlalchemy.exc import OperationalError

from http_fixtures import browser as browser, register
from link42_api import database, main, models, telemetry
from link42_common.time import utc_now


def test_original_api_and_installation_routes_are_preserved():
    """从原版导出的实际操作清单独立于新版路由目录结构。"""

    expected = set((Path(__file__).parent / "contracts" / "v0_6_34.routes").read_text().splitlines())
    actual = {
        f"{method.upper()} {path}"
        for path, operations in main.app.openapi()["paths"].items()
        for method in operations
    }
    hidden = (
        ("serve_uploaded_logo", {}),
        ("download_install_script", {"script_name": "{script_name}"}),
        ("download_install_asset", {"filename": "{filename}"}),
        ("download_install_asset", {"version": "{version}", "filename": "{filename}"}),
        ("download_udp2raw_install_asset", {"asset_name": "{asset_name}"}),
    )
    actual.update(f"GET {main.app.url_path_for(name, **params)}" for name, params in hidden)
    assert len(expected) == 112
    assert expected <= actual


def test_task_activity_filters_pagination_and_privacy(browser):
    one = register(browser, "one")["node_id"]
    two = register(browser, "two", "192.0.2.2")["node_id"]
    with database.SessionLocal.begin() as db:
        for number in range(1, 8):
            db.add(models.AgentTask(
                id=number, node_id=one if number < 6 else two, type="wireguard.apply_config",
                queue="query" if number == 2 else "control", status="failed" if number < 3 else "succeeded",
                payload={"config": "never-in-list"}, result={"error": "sensitive-result"},
            ))

    sql = []

    def collect(_conn, _cursor, statement, *_args):
        if "FROM agent_tasks" in statement:
            sql.append(statement)

    event.listen(database.engine, "before_cursor_execute", collect)
    try:
        first = browser.get("/api/tasks?limit=3").raise_for_status().json()
    finally:
        event.remove(database.engine, "before_cursor_execute", collect)
    assert len(sql) == 1
    assert "agent_tasks.payload" not in sql[0] and "agent_tasks.result" not in sql[0]
    assert [item["id"] for item in first["items"]] == [7, 6, 5]
    assert [item["node_name"] for item in first["items"]] == ["two", "two", "one"]
    assert first["next_before_id"] == 5
    assert not any(word in json.dumps(first) for word in ("never-in-list", "sensitive-result", "payload", "result"))

    with database.SessionLocal.begin() as db:
        db.add(models.AgentTask(node_id=two, type="wireguard.status"))
    second = browser.get("/api/tasks?limit=4&before_id=5").raise_for_status().json()
    assert [item["id"] for item in second["items"]] == [4, 3, 2, 1]
    assert second["next_before_id"] is None
    filtered = browser.get(f"/api/tasks?node_id={one}&queue=query&status=failed").raise_for_status().json()
    assert [item["id"] for item in filtered["items"]] == [2]
    assert browser.get(f"/api/tasks?node_id={two}&task_id=1").json()["items"] == []
    for bad in ["limit=0", "limit=101", "queue=bad", "status=all", "node_id=0", "before_id=-2", f"task_id={2**63}"]:
        assert browser.get(f"/api/tasks?{bad}").status_code == 422


def test_expired_tasks_are_identified_without_side_effects(browser):
    node = register(browser)["node_id"]
    now = utc_now()
    with database.SessionLocal.begin() as db:
        db.add_all([
            models.AgentTask(node_id=node, type="wireguard.status", deadline_at=now - timedelta(seconds=1)),
            models.AgentTask(node_id=node, type="gre.status", status="running", started_at=now - timedelta(hours=3)),
            models.AgentTask(node_id=node, type="gre.status", status="running", started_at=now, deadline_at=now),
            models.AgentTask(node_id=node, type="gre.status", status="succeeded", deadline_at=now),
            models.AgentTask(node_id=node, type="gre.status", status="running", created_at=now - timedelta(hours=3)),
        ])
    page = browser.get("/api/tasks").raise_for_status().json()
    assert [(item["status"], item["overdue"]) for item in page["items"]] == [
        ("running", True), ("succeeded", False), ("running", False), ("running", True), ("pending", True)
    ]
    with database.SessionLocal() as db:
        assert db.get(models.AgentTask, 1).status == "pending"
        assert db.get(models.AgentTask, 2).status == "running"


def test_health_and_metrics_require_different_credentials(browser):
    response = browser.get("/api/metrics", headers={"X-Request-ID": "client-chosen"}).raise_for_status()
    stats = response.json()
    assert sum(stats["response_classes"].values()) == stats["completed"] > 0
    assert stats["in_flight"] >= 1
    assert re.fullmatch("[a-f0-9]{24}", response.headers["X-Request-ID"])
    assert response.headers["Cache-Control"] == "no-store"
    browser.post("/api/auth/logout").raise_for_status()
    for path in ("/api/tasks", "/api/metrics"):
        denied = browser.get(path)
        assert denied.status_code == 401
        assert denied.headers["X-Request-ID"] != response.headers["X-Request-ID"]
    assert browser.get("/api/ready").json() == {"status": "ready"}
    with database.SessionLocal.begin() as db:
        main.set_setting(db, main.SETTING_CONTROLLER_VERSION, "upgrading")
    assert browser.get("/api/ready").status_code == 503
    assert browser.get("/api/health").json() == {"status": "ok"}


def test_metrics_do_not_lose_concurrent_updates():
    counters = telemetry.RequestMetrics()

    def record(status):
        counters.begin()
        counters.finish(status, 0.002, False)

    with ThreadPoolExecutor(8) as executor:
        list(executor.map(record, [200, 404, 503] * 200))
    data = counters.snapshot()
    assert data.in_flight == 0 and data.completed == 600
    assert data.response_classes["5xx"] == 200 and data.mean_duration_ms == 2


@pytest.mark.parametrize("path", ["/api/ready", "/third-party-api/looking-glass/v1/nodes"])
def test_error_envelopes_and_logs_do_not_leak_sql_or_request_data(path):
    application = FastAPI()
    telemetry.install(application)

    @application.get(path)
    def fail():
        raise OperationalError("private SQL text", {"token": "do-not-log"}, RuntimeError("internal detail"))

    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(telemetry.JsonLogFormatter())
    telemetry.logger.addHandler(handler)
    try:
        with TestClient(application) as client:
            response = client.get(path + "?token=query-value")
    finally:
        telemetry.logger.removeHandler(handler)
    assert response.status_code == 503
    assert response.headers["Retry-After"] == "2"
    assert set(response.json()) == ({"error"} if path.startswith("/third-party") else {"detail"})
    assert all(value not in response.text + stream.getvalue()
               for value in ("private SQL text", "do-not-log", "query-value", "internal detail"))
    events = [json.loads(line) for line in stream.getvalue().splitlines()]
    assert events and all(row["request_id"] == response.headers["X-Request-ID"] for row in events)
    assert events[-1]["http_status"] == 503


def test_unexpected_failure_preserves_headers_and_never_exposes_details():
    application = FastAPI()
    telemetry.install(application)

    @application.get("/api/internal")
    def fail():
        raise ValueError("test-sensitive-value")

    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(telemetry.JsonLogFormatter())
    telemetry.logger.addHandler(handler)
    try:
        with TestClient(application) as client:
            response = client.get("/api/internal")
    finally:
        telemetry.logger.removeHandler(handler)
    assert response.status_code == 500
    assert response.json() == {"detail": "request failed"}
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-frame-options"] == "DENY"
    trace, access = map(json.loads, stream.getvalue().splitlines())
    assert trace["exception"] == "ValueError" and trace["frames"]
    assert trace["request_id"] == response.headers["x-request-id"] == access["request_id"]
    assert "test-sensitive-value" not in response.text + stream.getvalue()
