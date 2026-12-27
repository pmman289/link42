"""在回环控制器演练分批升级和迁移下载。只合成状态回执，不在测试机上执行下载物。"""

from datetime import timedelta
import json
import os
from pathlib import Path
import re

import pytest
from playwright.sync_api import expect

from browser_accessibility import audit, axe_script as axe_script
from browser_web_forms import button, write_to
from browser_workflows import browser as browser, engine as engine, panel as panel
from control_fixtures import UPGRADE_PLATFORM, prepare_upgrade_release
from link42_api import main, models, schemas
from link42_api.routes import agent
from link42_common.security import hash_token
from link42_common.time import utc_now
from sqlalchemy import select

API = "/api/agent-upgrades"
FIRST = {"node_id": 1, "token": "browser-upgrade-only"}
TARGET = "0.7.1"


def setup_release(tmp_path, monkeypatch, *, legacy=False):
    monkeypatch.setattr(main.settings, "install_asset_dir", str(Path(__file__).resolve().parents[1]))
    with main.SessionLocal.begin() as db:
        prepare_upgrade_release(db, tmp_path, monkeypatch, "0.7.0" if legacy else TARGET)
        nodes = list(db.scalars(select(models.Node).order_by(models.Node.id)))
        nodes[0].agent_token_hash = hash_token(FIRST["token"])
        for name in ["东京中转", "香港出口", "香港备线", "广州核心", "法兰克福", "巴黎", "西雅图", "新加坡"]:
            node = models.Node(name=name, agent_token_hash=hash_token("browser-upgrade-sample"))
            db.add(node)
            nodes.append(node)
        for i, node in enumerate(nodes):
            node.agent_platform = UPGRADE_PLATFORM.copy()
            node.agent_capabilities = ["agent.self_upgrade"]
            node.agent_version = "0.6.28" if legacy or i >= 6 else "0.7.0"
            node.status = "online"
            node.last_seen_at = utc_now()
            node.region = ["浙江", "上海", "日本", "香港", "香港", "广东", "德国", "法国", "美国", "新加坡"][i]
        if not legacy:
            nodes[-1].agent_version = TARGET
            nodes[5].last_seen_at -= timedelta(hours=1)


def open_center(page):
    page.set_viewport_size({"width": 1366, "height": 870})
    page.emulate_media(reduced_motion="reduce")
    button(page, "批量升级").click()
    modal = page.get_by_role("dialog", name="Agent 批量升级")
    expect(modal).to_be_visible()
    return modal


def layout(page, name, width=1366, height=870):
    page.set_viewport_size({"width": width, "height": height})
    page.evaluate("document.fonts.ready")
    modal = page.locator(".upgradeModal")
    assert modal.evaluate("""el => el.scrollWidth <= el.clientWidth + 1 &&
        el.getBoundingClientRect().right <= window.innerWidth &&
        el.getBoundingClientRect().bottom <= window.innerHeight + 1"""), name
    directory = os.environ.get("LINK42_SCREENSHOTS")
    if directory:
        page.screenshot(path=Path(directory) / f"{name}.png", animations="disabled")


def test_plan_and_progress_survive_reopen_and_background_receipts(panel, monkeypatch, tmp_path, axe_script):
    page = panel
    setup_release(tmp_path, monkeypatch)
    modal = open_center(page)
    expect(button(modal, "核对升级名单")).to_be_disabled()
    button(modal, "暂不升级 2").click()
    expect(modal).to_contain_text("心跳超时")
    expect(modal.get_by_role("checkbox")).to_have_count(0)
    button(modal, "主控升级 5").click()
    modal.get_by_label("选择 杭州 #1").check()
    search = modal.get_by_label("筛选升级节点")
    search.fill("香港")
    modal.get_by_role("checkbox", name=re.compile("全选结果")).check()
    expect(modal).to_contain_text("含筛选外 1 台")
    search.fill("")
    expect(modal).to_contain_text("已选 3 台")
    layout(page, "upgrade-selection")
    await_count = modal.get_by_label("每批节点数量")
    expect(await_count).to_have_value("1")
    await_count.select_option("2")
    button(modal, "核对升级名单").click()
    expect(modal.get_by_role("listitem")).to_have_count(3)
    button(modal, "返回选择").click()
    await_count.select_option("1")
    button(modal, "核对升级名单").click()
    layout(page, "upgrade-review", 375, 812)
    with page.expect_response(write_to(API + "/batches")) as event:
        button(modal, "确认升级 3 台").click()
    created = event.value.json()
    assert [m["node_id"] for m in created["members"]] == [1, 4, 5]
    assert [m["status"] for m in created["members"]] == ["queued", "waiting", "waiting"]
    button(modal, "暂停下发").click()
    expect(modal).to_contain_text("已暂停")
    page.keyboard.press("Escape")
    expect(modal).to_have_count(0)
    with main.SessionLocal() as db:
        task, = agent.agent_poll(schemas.AgentPollRequest(**FIRST), db).tasks
        agent.agent_task_result(task.id, schemas.AgentTaskResultRequest(
            **FIRST, status="succeeded", result={"status": "staged"},
        ), db)
    modal = open_center(page)
    expect(modal).to_contain_text("重启确认中", timeout=10_000)
    layout(page, "upgrade-progress")
    with main.SessionLocal() as db:
        agent.agent_heartbeat(schemas.AgentHeartbeatRequest(
            **FIRST, agent_version=TARGET, platform={**UPGRADE_PLATFORM, "agent_upgrade": {
                "upgrade_id": task.payload["upgrade_id"], "target_version": TARGET, "status": "healthy",
            }},
        ), db)
    expect(modal).to_contain_text("升级成功", timeout=10_000)
    button(modal, "继续升级").click()
    expect(button(modal, "暂停下发")).to_be_visible()
    button(modal, "停止").click()
    button(modal, "确认停止").click()
    expect(modal).to_contain_text("已停止")
    expect(modal).to_contain_text("取消 2")
    layout(page, "upgrade-stopped-mobile", 320, 568)
    audit(page, axe_script, "stopped-batch")
    button(modal, "重新预检").click()
    expect(modal.get_by_label("升级预检与最近批次")).to_have_value("plan")
    modal.get_by_label("升级预检与最近批次").select_option(str(created["id"]))
    expect(modal).to_contain_text("已停止")


def test_legacy_downloads_are_scoped_and_never_enqueue_tasks(panel, monkeypatch, tmp_path, axe_script):
    page = panel
    setup_release(tmp_path, monkeypatch, legacy=True)
    button(page, "切换到夜间模式").click()
    modal = open_center(page)
    expect(button(modal, "安装器迁移 10")).to_have_attribute("aria-pressed", "true")
    modal.get_by_label("选择 上海 #2").check()
    modal.get_by_label("选择 香港出口 #4").check()
    layout(page, "upgrade-legacy")
    audit(page, axe_script, "legacy-plan")
    layout(page, "upgrade-legacy-mobile", 390, 844)
    layout(page, "upgrade-legacy-narrow", 320, 568)
    modal.get_by_label("上海 的迁移原因").click()
    expect(modal.locator("details[open]")).to_contain_text("旧版 systemd Agent")
    button(modal, "核对迁移名单").click()
    with page.expect_response(write_to(API + "/migration")):
        button(modal, "生成迁移文件").click()
    expect(modal).to_contain_text("已生成 2 台节点的迁移文件")
    layout(page, "upgrade-files", 390, 844)
    modal.get_by_text("核对清单编号与节点名称", exact=False).click()
    expect(modal.locator("dl > div").filter(has_text="node_2")).to_contain_text("上海")
    expect(modal.locator("dl > div").filter(has_text="node_4")).to_contain_text("香港出口")
    expect(modal.locator("dl")).not_to_contain_text("杭州")
    with page.expect_download() as download:
        button(modal, "下载迁移剧本").click()
    assert download.value.suggested_filename == "link42-migration-0.7.0.json"
    play, = json.loads(download.value.path().read_text())
    assert set(play["vars"]["link42_targets"]) == {"node_2", "node_4"}
    with page.expect_download() as template:
        button(modal, "下载清单模板").click()
    assert template.value.suggested_filename == "inventory.ini"
    assert "node_4 " in template.value.path().read_text()
    with main.SessionLocal() as db:
        assert not db.scalar(select(models.AgentUpgradeBatch.id))
        assert not db.scalar(select(models.AgentTask.id).where(models.AgentTask.type == "agent.self_upgrade"))


@pytest.mark.expects_http_error("POST", API + "/batches", 409)
def test_stale_selection_needs_new_preflight(panel, monkeypatch, tmp_path, axe_script):
    page = panel
    setup_release(tmp_path, monkeypatch)
    modal = open_center(page)
    modal.get_by_role("checkbox", name=re.compile("全选")).check()
    audit(page, axe_script, "upgrade-preflight")
    button(modal, "核对升级名单").click()
    with main.SessionLocal.begin() as db:
        db.get(models.Node, 3).agent_controller_url = "https://different.example"
    button(modal, "确认升级 5 台").click()
    expect(modal.get_by_role("alert")).to_contain_text("刷新预检")
    button(modal, "刷新预检").click()
    expect(button(modal, "核对升级名单")).to_be_disabled()
    with main.SessionLocal() as db:
        assert not db.scalar(select(models.AgentUpgradeBatch.id))


def test_mobile_failure_resume_and_recovery_from_an_unreadable_catalog(panel, tmp_path, monkeypatch):
    page = panel
    setup_release(tmp_path, monkeypatch)
    page.emulate_media(reduced_motion="reduce")
    page.set_viewport_size({"width": 375, "height": 812})
    button(page, "节点列表").click()
    button(page, "批量升级").click()
    modal = page.get_by_role("dialog", name="Agent 批量升级")
    modal.get_by_role("checkbox", name=re.compile("全选")).check()
    button(modal, "核对升级名单").click()
    button(modal, "确认升级 5 台").click()
    expect(modal).to_contain_text("待领取")
    with main.SessionLocal() as db:
        task, = agent.agent_poll(schemas.AgentPollRequest(**FIRST), db).tasks
        agent.agent_task_result(task.id, schemas.AgentTaskResultRequest(
            **FIRST, status="failed", result={"status": "rolled_back"},
        ), db)
    expect(modal).to_contain_text("Agent 已回滚", timeout=10_000)
    expect(modal).to_contain_text("待下发 4")
    page.keyboard.press("Escape")
    manifest = tmp_path / "test-releases/manifest.json"
    snapshot = manifest.read_bytes()
    manifest.write_text("unreadable")
    button(page, "批量升级").click()
    expect(modal).to_contain_text("已暂停")
    button(modal, "继续升级").click()
    expect(modal.get_by_role("alert")).to_contain_text("跳过 1 台失败节点")
    button(modal, "确认继续").click()
    expect(modal).to_contain_text("发布清单暂不可用")
    manifest.write_bytes(snapshot)
    button(modal, "继续升级").click()
    button(modal, "确认继续").click()
    expect(modal).to_contain_text("待领取")
    expect(modal).to_contain_text("待下发 3")
    button(modal, "停止").click()
    button(modal, "确认停止").click()
    expect(modal).to_contain_text("已停止")
    expect(modal).to_contain_text("取消 4")
    layout(page, "upgrade-after-rollback", 375, 812)
