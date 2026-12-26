"""真实 HTTP 处理链上的监测版本、SQLite 复用主键和采样边界。"""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta, timezone
from threading import Barrier

import pytest
from pydantic import ValidationError

from http_fixtures import browser as browser, register
from link42_api import database, models, schemas
from link42_common.time import utc_now

WG = "/api/wireguard/configs/1/link-monitor"
GRE = "/api/connection-endpoints/1/link-monitor"
MONITOR = "/api/link-monitors/1"
SAMPLES = MONITOR + "/samples"
PAYLOAD = {"name": "线路", "target_host": "192.0.2.2"}
VERSION = "X-Link42-Revision"
EXPECTED = "X-Link42-If-Revision"


def owner(path):
    if path == WG:
        return models.WireGuardInterface(node_id=1, name="wg0")
    return models.ConnectionEndpoint(node_id=1, connection_id=1, interface_name="gre0", role="local")


@pytest.fixture
def agent(browser):
    identity = register(browser)
    with database.SessionLocal.begin() as db:
        db.add(models.Connection(protocol_type="gre", name="gre0"))
        db.flush()
        db.add_all([owner(WG), owner(GRE)])
    return identity


def stale(response):
    assert response.status_code == 412
    assert response.json() == {"detail": "resource revision changed"}


@pytest.mark.parametrize("path", [WG, GRE])
def test_empty_binding_revision_rejects_replaced_endpoint_and_concurrent_create(browser, agent, path):
    first = browser.get(path).raise_for_status()
    assert first.json() is None
    other = browser.get(GRE if path == WG else WG).raise_for_status()
    stale(browser.post(path, json=PAYLOAD, headers={EXPECTED: other.headers[VERSION]}))
    # 同秒、同号、同名重建配置，旧表单仍不能在新配置上创建监测。
    with database.SessionLocal.begin() as db:
        replacement = owner(path)
        old = db.get(type(replacement), 1)
        replacement.created_at = old.created_at
        db.delete(old)
        db.flush()
        db.add(replacement)
    stale(browser.post(path, json=PAYLOAD, headers={EXPECTED: first.headers[VERSION]}))
    empty = browser.get(path).raise_for_status()
    assert empty.json() is None
    guarded = {EXPECTED: empty.headers[VERSION]}
    created = browser.post(path, json=PAYLOAD, headers=guarded).raise_for_status()
    assert created.headers[VERSION] != empty.headers[VERSION]
    stale(browser.post(path, json={**PAYLOAD, "name": "迟到创建"}, headers=guarded))
    assert browser.get(path).json()["name"] == PAYLOAD["name"]


@pytest.mark.parametrize("path", [WG, GRE])
def test_revision_ignores_metrics_but_blocks_stale_settings_samples_and_deletion(browser, agent, path):
    created = browser.post(path, json=PAYLOAD).raise_for_status()
    guarded = {EXPECTED: created.headers[VERSION]}
    browser.post("/api/agent/link-monitors/poll", json=agent).raise_for_status()
    browser.post("/api/agent/link-monitors/result", json={
        **agent, "results": [{"monitor_id": 1, "success": True, "checked_at": utc_now().isoformat()}],
    }).raise_for_status()
    data = browser.get(SAMPLES, headers=guarded).raise_for_status()
    assert data.json()["summary"]["sample_count"] == 1
    assert data.json()["summary"]["last_success"] is True
    assert data.json()["summary"]["last_latency_ms"] is None
    assert data.headers[VERSION] == created.headers[VERSION] == browser.get(path).headers[VERSION]
    changed = browser.patch(MONITOR, json={"interval_seconds": 31}, headers=guarded).raise_for_status()
    assert changed.headers[VERSION] != created.headers[VERSION]
    assert changed.headers[VERSION] == browser.get(path).headers[VERSION]
    stale(browser.get(SAMPLES, headers=guarded))
    stale(browser.patch(MONITOR, json={"enabled": False}, headers=guarded))
    stale(browser.post(path, json=PAYLOAD, headers=guarded))
    stale(browser.delete(MONITOR, headers=guarded))
    assert browser.get(path).json()["interval_seconds"] == 31
    # 不传版本的原协议客户端仍可写入。
    browser.patch(MONITOR, json={"name": "无版本客户端"}).raise_for_status()
    browser.delete(MONITOR).raise_for_status()
    assert browser.get(path).json() is None


@pytest.mark.parametrize("path", [WG, GRE])
def test_paused_unsampled_monitor_reports_no_last_result(browser, agent, path):
    browser.post(path, json={**PAYLOAD, "enabled": False}).raise_for_status()
    summary = browser.get(path).raise_for_status().json()["summary"]
    assert summary["enabled"] is False
    assert summary["sample_count"] == 0
    assert summary["last_success"] is None
    assert summary == browser.get(SAMPLES).raise_for_status().json()["summary"]


def test_competing_writers_can_only_apply_one_patch(browser, agent):
    initial = browser.post(WG, json=PAYLOAD).raise_for_status()
    barrier = Barrier(2, timeout=5)

    def save(interval):
        barrier.wait()
        return browser.patch(
            MONITOR, json={"interval_seconds": interval}, headers={EXPECTED: initial.headers[VERSION]},
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        responses = sorted(pool.map(save, (19, 37)), key=lambda response: response.status_code)
    winner, loser = responses
    stale(loser)
    actual = browser.get(WG).raise_for_status()
    assert winner.status_code == 200
    assert winner.headers[VERSION] == actual.headers[VERSION]
    assert winner.json()["interval_seconds"] == actual.json()["interval_seconds"]


def test_same_second_recreation_rejects_old_samples_and_revision(browser, agent, monkeypatch):
    second = (utc_now() - timedelta(seconds=5)).replace(microsecond=0)
    original = second + timedelta(microseconds=123456)
    recreated = second + timedelta(microseconds=123458)
    with monkeypatch.context() as clock:
        clock.setattr("link42_api.monitoring.utc_now", lambda: original)
        first = browser.post(WG, json=PAYLOAD).raise_for_status()
        browser.delete(MONITOR).raise_for_status()
        clock.setattr("link42_api.monitoring.utc_now", lambda: recreated)
        second_record = browser.post(WG, json=PAYLOAD).raise_for_status()
    assert first.json()["id"] == second_record.json()["id"] == 1
    assert first.headers[VERSION] != second_record.headers[VERSION]
    stale(browser.delete(MONITOR, headers={EXPECTED: first.headers[VERSION]}))
    stale(browser.patch(MONITOR, json={"enabled": False}, headers={EXPECTED: first.headers[VERSION]}))

    def sample(latency, at=None, *, host=False):
        item = {"monitor_id": 1, "success": True, "latency_ms": latency}
        if at is not None:
            item["checked_at"] = at.isoformat()
        if host:
            item["target_host"] = PAYLOAD["target_host"]
        return item

    local = recreated.replace(tzinfo=UTC).astimezone(timezone(timedelta(hours=8)))
    browser.post("/api/agent/link-monitors/result", json={
        **agent, "results": [
            sample(100, original), sample(101, original + timedelta(microseconds=1), host=True),
            sample(102, second), sample(103), sample(104, host=True),
            sample(10, local, host=True), sample(20, second + timedelta(seconds=1)),
        ],
    }).raise_for_status()
    chart = browser.get(SAMPLES).raise_for_status().json()
    assert [s["latency_ms"] for s in chart["samples"]] == [10, 20]
    assert chart["samples"][0]["checked_at"] == recreated.isoformat()
    assert chart["summary"] == browser.get(WG).json()["summary"]


def test_undated_results_only_once_after_claim_even_with_a_coarse_clock(browser, agent, monkeypatch):
    now = utc_now().replace(microsecond=0)
    monkeypatch.setattr("link42_api.monitoring.utc_now", lambda: now)
    monkeypatch.setattr("link42_api.routes.agent.utc_now", lambda: now)
    browser.post(WG, json=PAYLOAD).raise_for_status()
    batch = {
        **agent, "results": [
            {"monitor_id": 1, "success": True, "latency_ms": 42},
            {"monitor_id": 1, "success": False},
        ],
    }
    path = "/api/agent/link-monitors/result"
    browser.post(path, json=batch).raise_for_status()
    assert browser.get(SAMPLES).json()["samples"] == []
    assert browser.post("/api/agent/link-monitors/poll", json=agent).json()["monitors"]
    browser.post(path, json=batch).raise_for_status()
    browser.post(path, json=batch).raise_for_status()
    points = browser.get(SAMPLES).json()["samples"]
    assert [point["latency_ms"] for point in points] == [42, None]
    assert [point["checked_at"] for point in points] == [now.isoformat()] * 2
    now += timedelta(seconds=10)
    browser.post(path, json=batch).raise_for_status()
    assert browser.get(SAMPLES).json()["samples"] == points


def test_utc_overflow_returns_422_before_recording_any_sample(browser, agent):
    browser.post(WG, json=PAYLOAD).raise_for_status()
    path = "/api/agent/link-monitors/result"
    valid = {"monitor_id": 1, "success": True, "checked_at": utc_now().isoformat()}
    invalid = {**valid, "checked_at": "0001-01-01T00:00:00+01:00"}
    response = browser.post(path, json={**agent, "results": [valid, invalid]})
    assert response.status_code == 422
    assert response.json()["detail"][0]["loc"] == ["body", "results", 1, "checked_at"]
    assert browser.get(SAMPLES).json()["samples"] == []
    browser.post(path, json={**agent, "results": [valid]}).raise_for_status()
    assert len(browser.get(SAMPLES).json()["samples"]) == 1


@pytest.mark.parametrize("stamp", [
    "0001-01-01T00:00:00+00:01", "9999-12-31T23:59:59-01:00", "2025-02-29T00:00:00Z",
])
def test_invalid_timestamp_is_a_validation_error(stamp):
    with pytest.raises(ValidationError) as exc:
        schemas.AgentLinkMonitorResultItem(monitor_id=1, checked_at=stamp, success=False)
    assert exc.value.errors()[0]["loc"] == ("checked_at",)


@pytest.mark.parametrize(("stamp", "expected"), [
    ("0001-01-01T01:00:00+01:00", datetime.min),
    ("9999-12-31T22:59:59.999999-01:00", datetime.max),
    ("2024-02-29T13:05:06.000007+08:00", datetime(2024, 2, 29, 5, 5, 6, 7)),
    ("2026-01-01T00:00:00", datetime(2026, 1, 1)),
])
def test_valid_timestamp_uses_database_utc(stamp, expected):
    item = schemas.AgentLinkMonitorResultItem(monitor_id=1, checked_at=stamp, success=True)
    assert item.checked_at == expected
