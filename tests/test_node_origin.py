"""节点实际访问地址、升级快照与旧版升级边界。所有资产均为不可执行的临时数据。"""

import json
from pathlib import Path

import pytest
from fastapi import HTTPException
from pydantic import ValidationError
from sqlalchemy import select

from control_fixtures import IDENTITY, UPGRADE_PLATFORM, prepare_upgrade_release
from control_fixtures import db as db
from http_fixtures import browser as browser
from link42_agent.config import controller_origin
from link42_api import agent_releases, main, models, schemas
from link42_api.config import settings
from link42_api.routes import agent, upgrades
from link42_api.system_settings import SETTING_CONTROLLER_URL, set_setting

EDGE = "https://[2001:db8::5]:8443"
DEFAULT = "http://controller.test"
TARGET = "0.7.1"
NODE = "/api/nodes/1"
VERSION_HEADER = "X-Link42-If-Revision"


def test_global_origin_matches_node_rules_and_rejected_changes_leave_it_intact(browser):
    values = {"username": "operator", "controller_url": EDGE + "/"}
    saved = browser.patch("/api/settings", json=values).raise_for_status().json()
    assert saved["controller_url"] == EDGE
    for invalid in ["https://host?", "https://h{a,b}", "http://10.1"]:
        assert browser.patch("/api/settings", json={**values, "controller_url": invalid}).status_code == 422
    assert browser.get("/api/settings").json()["controller_url"] == EDGE
    result = browser.post("/api/nodes", json={"name": "old", "endpoint_ips": ["192.0.2.3"]}).json()
    assert set(result) == {"node", "agent_token", "effective_controller_url"}
    assert result["node"]["agent_controller_url"] is None and result["effective_controller_url"] == EDGE
    # 数据库升级前存入的不兼容地址不能阻止管理员撤销旧令牌，也不能生成错误的命令。
    with main.SessionLocal.begin() as session:
        set_setting(session, SETTING_CONTROLLER_URL, "https://old.example.org?")
    rotated = browser.post(NODE + "/rotate-agent-token").raise_for_status().json()
    assert rotated["effective_controller_url"] is None and rotated["agent_token"] != result["agent_token"]


def test_origin_survives_old_agent_registration_partial_edit_and_rotation(browser, tmp_path, monkeypatch):
    created = browser.post("/api/nodes", json={
        "name": "edge", "endpoint_ips": ["192.0.2.1"], "agent_controller_url": EDGE + "/",
    }).raise_for_status().json()
    assert created["node"]["agent_controller_url"] == created["effective_controller_url"] == EDGE
    identity = {"node_id": 1, "token": created["agent_token"]}
    browser.post("/api/agent/register", json={
        **identity, "hostname": "edge", "platform": UPGRADE_PLATFORM,
        "agent_version": "0.6.28", "protocol_version": 1, "capabilities": ["agent.self_upgrade"],
    }).raise_for_status()
    with main.SessionLocal.begin() as session:
        prepare_upgrade_release(session, tmp_path, monkeypatch, TARGET)
    row = browser.patch(NODE, json={"region": "广州"}).raise_for_status().json()
    assert row["agent_controller_url"] == EDGE
    assert browser.get("/api/nodes").json()[0]["agent_controller_url"] == EDGE
    rotated = browser.post(NODE + "/rotate-agent-token", headers={
        VERSION_HEADER: row["revision"],
    }).raise_for_status().json()
    assert rotated["node"]["agent_controller_url"] == rotated["effective_controller_url"] == EDGE
    assert rotated["agent_token"] != identity["token"]
    assert browser.post("/api/agent/tasks/poll", json=identity).status_code == 401
    identity["token"] = rotated["agent_token"]
    plan = browser.get(NODE + "/agent/upgrade-plan").raise_for_status().json()
    assert plan["upgrade_mode"] == "manual" and "systemd" in plan["reason"]
    assert EDGE + "/sh/link42-agent.sh" in plan["manual_command"]
    assert DEFAULT not in plan["manual_command"] and identity["token"] not in plan["manual_command"]
    for force in (False, True):
        assert browser.post(NODE + "/agent/upgrade", json={"force": force}).status_code == 409
    # 模拟节点完成本地安装后重新注册，再验证新版远端升级及旧令牌保护。
    browser.post("/api/agent/register", json={
        **identity, "hostname": "edge", "platform": UPGRADE_PLATFORM,
        "agent_version": "0.7.0", "protocol_version": 1, "capabilities": ["agent.self_upgrade"],
    }).raise_for_status()
    assert browser.get(NODE + "/agent/upgrade-plan").json()["upgrade_mode"] == "self_upgrade"
    revision = rotated["node"]["revision"]
    changed = browser.patch(NODE, json={"agent_controller_url": None}, headers={
        VERSION_HEADER: revision,
    }).raise_for_status().json()
    assert changed["agent_controller_url"] is None and changed["revision"] != revision
    for operation in ("/rotate-agent-token", "/agent/upgrade"):
        stale = browser.post(NODE + operation, json={}, headers={VERSION_HEADER: revision})
        assert stale.status_code == 412
    assert browser.patch(NODE, json={"agent_controller_url": EDGE + "/path"}).status_code == 422
    assert browser.get(NODE).json()["agent_controller_url"] is None
    assert DEFAULT in browser.get(NODE + "/agent/upgrade-plan").json()["manual_command"]
    browser.post(NODE + "/agent/upgrade", json={}).raise_for_status()
    task, = browser.post("/api/agent/tasks/poll", json=identity).raise_for_status().json()["tasks"]
    assert task["payload"]["download_url"].startswith(DEFAULT + "/api/")


@pytest.mark.parametrize("url", [
    "", " ", "/api", "file:///tmp/asset", "https://user:pass@host", "https://@host", "https://host:",
    "http://host:0", "http://host:65536", "https://host/path", "https://host/;", "https://host?",
    "https://host/#", "http://host;other", "https://h{a,b}", "https://host..zone", "https://[::1]extra",
    "https://127.1", "https://0x7f000001", "https://10.0.0.999", "https://010.0.0.1", "http://" + "a" * 249,
])
def test_reject_ambiguous_controller_addresses_on_create_and_patch(url):
    with pytest.raises(ValidationError):
        schemas.ControllerSettingsUpdate(username="operator", controller_url=url)
    with pytest.raises(ValidationError):
        schemas.NodeCreate(name="edge", endpoint_ips=["192.0.2.1"], agent_controller_url=url)
    with pytest.raises(ValidationError):
        schemas.NodeUpdate(agent_controller_url=url)


@pytest.mark.parametrize("url", [
    "http://192.0.2.1", EDGE, "https://panel.example.org:443", "http://[fe80::1%br-lan]:8123",
])
def test_addresses_round_trip_through_agent_parser(url):
    value = " " + url.replace("http", "HTTP") + "/ "
    cleaned = schemas.NodeUpdate(agent_controller_url=value).agent_controller_url
    default = schemas.ControllerSettingsUpdate(username="operator", controller_url=value).controller_url
    assert cleaned == default == url and controller_origin(cleaned) == url


def queue(db):
    record = upgrades.request_agent_upgrade(1, schemas.AgentUpgradeRequest(), db)
    return db.get(models.AgentTask, record.task_id)


def poll(db):
    return agent.agent_poll(schemas.AgentPollRequest(**IDENTITY), db).tasks


@pytest.fixture
def edge(db, tmp_path, monkeypatch):
    prepare_upgrade_release(db, tmp_path, monkeypatch, TARGET)
    node = db.get(models.Node, 1)
    node.agent_version = "0.7.0"
    node.agent_controller_url = EDGE
    db.commit()
    return node


def test_node_override_allows_missing_system_address_and_ignores_global_edits(db, edge):
    set_setting(db, SETTING_CONTROLLER_URL, "")
    db.commit()
    assert agent_releases.controller_url_for_agent(db) == ""
    assert agent_releases.controller_url_for_agent(db, edge) == EDGE
    task = queue(db)
    assert task.payload["download_url"] == EDGE + f"/api/agent/releases/{TARGET}/download?platform=linux-x64"
    set_setting(db, SETTING_CONTROLLER_URL, "https://other.test")
    db.commit()
    assert queue(db).id == task.id
    claimed, = poll(db)
    assert claimed.id == task.id and claimed.payload["download_url"] == task.payload["download_url"]


def test_invalid_saved_override_never_falls_back_to_a_different_origin(db, edge):
    edge.agent_controller_url = "https://host.invalid/path"
    db.commit()
    assert agent_releases.build_agent_manual_upgrade_command(edge, TARGET, db) is None
    assert upgrades.get_agent_upgrade_plan(1, db=db).upgrade_mode == "unavailable"
    with pytest.raises(HTTPException) as error:
        queue(db)
    assert error.value.status_code == 409


@pytest.mark.parametrize("retry_before_poll", [False, True])
def test_changing_origin_invalidates_pending_upgrade_and_retry_uses_new_origin(db, edge, retry_before_poll):
    previous = queue(db)
    edge.agent_controller_url = None
    db.commit()
    if not retry_before_poll:
        assert poll(db) == []
    current = queue(db)
    assert current.id != previous.id and previous.status == "failed"
    assert previous.started_at is None and previous.finished_at
    assert current.status == "pending" and edge.agent_update_status == "queued"
    assert current.payload["download_url"].startswith(DEFAULT + "/api/")
    claimed, = poll(db)
    assert claimed.id == current.id


def test_changing_origin_never_replaces_an_upgrade_already_on_the_node(db, edge):
    task = queue(db)
    assert poll(db)[0].id == task.id
    edge.agent_controller_url = None
    db.commit()
    with pytest.raises(HTTPException) as error:
        queue(db)
    assert error.value.status_code == 409
    db.rollback()
    assert task.status == "running" and task.payload["download_url"].startswith(EDGE + "/api/")
    assert list(db.scalars(select(models.AgentTask.id))) == [task.id]


@pytest.mark.parametrize("current,target,mode", [
    ("0.6.13", "0.6.14", "self_upgrade"),
    ("0.6.28", "0.7.0", "manual"),
    ("0.6.34", "0.7.0", "manual"),
    ("0.6.34+build.2", "0.8.0", "manual"),
    ("0.7.0", "0.7.1", "self_upgrade"),
])
def test_only_crossing_the_old_openwrt_upgrade_boundary_requires_local_install(db, edge, current, target, mode):
    edge.agent_platform = {"service_manager": "openwrt-uci", "os": "linux", "libc": "musl"}
    edge.agent_version = current
    db.commit()
    path = Path(settings.agent_release_dir) / "manifest.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    asset = data["releases"][TARGET]["assets"]["linux-x64"]
    source = {**asset, "install_mode": "source"}
    path.write_text(json.dumps({
        "latest": target, "releases": {target: {"assets": {"openwrt-source": source}}},
    }), encoding="utf-8")
    plan = upgrades.get_agent_upgrade_plan(1, db=db)
    assert plan.upgrade_mode == mode
    assert "sudo" not in plan.manual_command and EDGE in plan.manual_command
    if mode == "manual":
        assert "OpenWrt" in plan.reason and "手动" in plan.reason
        for force in (False, True):
            with pytest.raises(HTTPException) as error:
                upgrades.request_agent_upgrade(1, schemas.AgentUpgradeRequest(force=force), db)
            assert error.value.status_code == 409
        assert db.scalar(select(models.AgentTask.id)) is None
    else:
        task = queue(db)
        claimed, = poll(db)
        assert claimed.id == task.id and claimed.payload["upgrade_mode"] == "source"


@pytest.mark.parametrize("current", ["0.6.13", "0.6.28", "0.6.34+build.1", "0.6.35"])
@pytest.mark.parametrize("capability_only", [True, False])
def test_legacy_systemd_upgrade_requires_manual_install_even_for_queued_tasks(
    db, tmp_path, monkeypatch, current, capability_only,
):
    release = prepare_upgrade_release(db, tmp_path, monkeypatch, "0.7.0")
    node = db.get(models.Node, 1)
    node.agent_version = current
    node.agent_capabilities = ["agent.self_upgrade", "service:systemd"]
    if capability_only:
        node.agent_platform = {"arch": "x64", "glibc": "2.31"}
    db.commit()
    plan = upgrades.get_agent_upgrade_plan(1, db=db)
    assert plan.upgrade_mode == "manual" and plan.matched_asset is None
    assert "systemd" in plan.reason and "原服务名" in plan.reason
    assert "sudo env" in plan.manual_command and "LINK42_AGENT_VERSION=0.7.0" in plan.manual_command
    for force in (False, True):
        with pytest.raises(HTTPException) as error:
            upgrades.request_agent_upgrade(1, schemas.AgentUpgradeRequest(force=force), db)
        assert error.value.status_code == 409
    assert db.scalar(select(models.AgentTask.id)) is None
    # 升级前已经排队、没有平台快照的旧任务也要核实实际升级能力。
    previous = models.AgentTask(
        node_id=1, type="agent.self_upgrade",
        payload={**release, "install_path": "/usr/local/bin/link42-agent"},
    )
    db.add(previous)
    db.commit()
    assert not poll(db)
    assert previous.status == "failed" and previous.started_at is None
    assert "systemd" in previous.result["error"]
