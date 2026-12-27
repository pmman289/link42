"""验证批量升级管理接口和多个主控请求同时到达时的事务边界。"""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from uuid import uuid4

import pytest
from fastapi import HTTPException
from sqlalchemy import select

from control_fixtures import prepare_upgrade_release
from http_fixtures import browser as browser, register
from link42_api import database, models
from link42_api.schemas.upgrade_batches import UpgradeBatchStart
from link42_api.upgrade_batches import begin_batch

API = "/api/agent-upgrades"


def test_upgrades_are_admin_only_and_writes_need_csrf(browser):
    assert browser.get(API + "/plan").headers["cache-control"] == "no-store"
    assert browser.get(API + "/batches/1").status_code == 404
    for route in ("/batches", "/batches/1/control", "/migration"):
        assert browser.post(API + route, json={}, headers={"X-Link42-CSRF": "0"}).status_code == 403
    browser.post("/api/auth/logout").raise_for_status()
    for route in ("/plan", "/batches/1"):
        assert browser.get(API + route).status_code == 401
    for route in ("/batches", "/batches/1/control", "/migration"):
        assert browser.post(API + route, json={}).status_code == 401


@pytest.mark.parametrize("same_request", [True, False])
def test_concurrent_approval_uses_one_batch_and_one_queue_entry(browser, tmp_path, monkeypatch, same_request):
    register(browser, capabilities=["agent.self_upgrade"])
    with database.SessionLocal.begin() as db:
        prepare_upgrade_release(db, tmp_path, monkeypatch, "0.7.1")
    plan = browser.get(API + "/plan").raise_for_status().json()
    choices = [{"node_id": n["node_id"], "revision": n["revision"]} for n in plan["nodes"]]
    request = UpgradeBatchStart(request_id=uuid4().hex, target_version=plan["target_version"], nodes=choices)
    other = request if same_request else request.model_copy(update={"request_id": uuid4().hex})
    barrier = Barrier(2)

    def approve(payload):
        with database.SessionLocal() as db:
            barrier.wait(timeout=5)
            try:
                return begin_batch(db, payload).id
            except HTTPException as error:
                return error.status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = sorted(pool.map(approve, (request, other)))
    assert results == ([1, 1] if same_request else [1, 409])
    with database.SessionLocal() as db:
        assert list(db.scalars(select(models.AgentUpgradeBatch.id))) == [1]
        assert len(list(db.scalars(select(models.AgentTask.id).where(
            models.AgentTask.type == "agent.self_upgrade",
        )))) == 1
    read = browser.get(API + "/batches/1").raise_for_status()
    assert "identity" not in read.text and "upgrade_id" not in read.text
    assert read.json()["members"][0]["status"] == "queued"
