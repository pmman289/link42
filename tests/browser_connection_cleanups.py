"""在临时主控验证连接清理、人工确认和并发冲突。仅模拟 Agent 回执。"""

from datetime import timedelta
from uuid import uuid4

import pytest
from playwright.sync_api import expect

from browser_accessibility import audit, axe_script as axe_script
from browser_async_ui import hold
from browser_monitor_guards import other_admin
from browser_web_forms import button, write_to
from browser_workflows import browser as browser, engine as engine, panel as panel
from http_fixtures import register
from link42_api import main, models
from link42_common.time import utc_now
from test_connection_paths import claim, finish
from visual_workflows import check_layout

pytestmark = pytest.mark.parametrize("panel", ["empty"], indirect=True)
ROOT = "/api/connection-cleanups"
RETRY = ROOT + "/1/retry"
DISMISS = ROOT + "/1/dismiss"


@pytest.fixture(autouse=True)
def agent(browser):
    return register(browser, "杭州")


def seed(name="wg-east", status="failed", protocol="wireguard", previous=None):
    revision = uuid4().hex
    identity = f"{protocol}:1:{uuid4().hex}"
    with main.SessionLocal.begin() as db:
        task = models.AgentTask(
            node_id=1, type=protocol + ".delete_config", status=status,
            payload={"node_id": 1, "config_identity": identity, "interface_name": name, "interface_id": 1},
            result={"error": "private-test-error"} if status == "failed" else None,
        )
        db.add(task)
        db.flush()
        db.add(models.ConnectionCleanup(
            revision=revision, node_id=1, task_id=task.id, config_identity=identity, protocol=protocol,
            interface_name=name, previous_name=previous, uci=False,
        ))
    return {"revision": revision, "interface_name": name}


def open_tasks(page):
    page.emulate_media(reduced_motion="reduce")
    with page.expect_response(write_to(ROOT, "GET")) as records:
        button(page, "任务中心").click()
    assert records.value.ok
    assert "private-test-error" not in records.value.text()
    assert "config_identity" not in records.value.text()
    return page.locator("section[aria-labelledby=cleanup-title]")


def test_retry_displays_new_task_until_agent_ack(panel, browser, agent, axe_script):
    page = panel
    confirmation = seed(previous="wg-west")
    panel = open_tasks(page)
    row = panel.get_by_role("listitem")
    expect(row).to_contain_text("杭州")
    expect(row).to_contain_text("wg-east")
    expect(row).to_contain_text("关联名 wg-west")
    expect(row).to_contain_text("已失败")
    expect(row).to_contain_text("WireGuard")
    expect(page.locator(".activityRow")).to_have_count(1)
    assert confirmation["revision"] not in page.content()
    check_layout(page, "cleanups", 1366, 840)
    audit(page, axe_script, "cleanup-list")
    button(page, "暂停自动更新").click()
    retry = button(row, "重试清理")
    retry.focus()
    page.keyboard.press("Enter")
    dialog = page.get_by_role("dialog", name="重试清理")
    expect(button(dialog, "关闭")).to_be_focused()
    page.keyboard.press("Tab")
    expect(dialog.get_by_role("textbox")).to_be_focused()
    dialog.get_by_role("textbox").fill("wg-west")
    expect(button(dialog, "确认重试清理")).to_be_disabled()
    page.keyboard.press("Escape")
    expect(retry).to_be_focused()
    retry.click()
    expect(dialog.get_by_role("textbox")).to_have_value("")
    dialog.get_by_role("textbox").fill("wg-east")
    route = hold(page, RETRY, "POST", button(dialog, "确认重试清理").click)
    assert route.request.post_data_json == confirmation
    page.keyboard.press("Escape")
    expect(button(dialog, "处理中…")).to_be_disabled()
    result = route.fetch()
    assert result.ok and result.json() == {"status": "queued"}
    route.fulfill(response=result)
    expect(dialog).to_have_count(0)
    expect(row).to_contain_text("排队中")
    expect(button(row, "放弃清理")).to_have_count(0)
    expect(retry).to_have_count(0)
    expect(page.locator(".activityRow")).to_have_count(2)
    expect(button(page, "恢复自动更新")).to_be_visible()

    task = claim(browser, agent, "wireguard.delete_config")
    button(page, "刷新").click()
    expect(row).to_contain_text("执行中")
    button(row, "任务 #" + str(task["id"])).click()
    expect(page.get_by_label("任务编号", exact=True)).to_have_value(str(task["id"]))
    expect(page.get_by_role("heading", name="执行记录")).to_be_focused()
    expect(page.locator(".activityRow")).to_have_count(1)
    finish(browser, agent, task)
    button(page, "刷新").click()
    expect(panel).to_have_count(0)
    expect(page.locator(".activityRow")).to_contain_text("已成功")


def test_dismiss_offline_cleanup_requires_exact_name_and_explicit_consent(panel, axe_script):
    page = panel
    confirmation = seed("gre-east", "cancelled", "gre", "gre-old")
    with main.SessionLocal.begin() as db:
        node = db.get(models.Node, 1)
        node.last_seen_at = utc_now() - timedelta(days=2)
        node.name = "杭州-" + "edge" * 17
    button(page, "刷新").click()
    button(page, "切换到夜间模式").click()
    panel = open_tasks(page)
    expect(panel).to_contain_text("GRE")
    expect(panel).to_contain_text("已取消")
    expect(panel).to_contain_text("节点上线后可重试")
    expect(button(panel, "重试清理")).to_be_disabled()
    for width, height in [(851, 660), (390, 844), (320, 568)]:
        check_layout(page, "cleanups-dark", width, height)
        assert panel.evaluate("el => el.scrollWidth <= el.clientWidth")
    button(panel, "放弃清理").click()
    dialog = page.get_by_role("dialog", name="放弃清理")
    expect(dialog).to_contain_text("释放接口名")
    expect(dialog).to_contain_text("不再重试")
    expect(dialog).to_contain_text("文件会保留")
    expect(dialog).to_contain_text("gre-old")
    consent = dialog.get_by_role("checkbox")
    confirm = button(dialog, "确认放弃清理")
    expect(consent).not_to_be_checked()
    expect(confirm).to_be_disabled()
    entry = dialog.get_by_role("textbox")
    entry.fill("gre-east")
    expect(confirm).to_be_disabled()
    entry.fill("GRE-east")
    consent.check()
    expect(confirm).to_be_disabled()
    entry.fill("gre-east")
    check_layout(page, "cleanup-dismiss", 375, 812)
    audit(page, axe_script, "cleanup-dismiss")
    with page.expect_response(write_to(DISMISS)) as response:
        confirm.click()
    assert response.value.ok and response.value.request.post_data_json == confirmation
    expect(dialog).to_have_count(0)
    expect(panel).to_have_count(0)
    expect(page.get_by_role("heading", name="执行记录")).to_be_focused()
    expect(page.locator(".toast")).to_contain_text("已放弃清理")
    with main.SessionLocal() as db:
        assert db.query(models.ConnectionCleanup).count() == 0
        assert db.query(models.AgentTask).one().status == "cancelled"


@pytest.mark.expects_http_error("POST", RETRY, 412)
def test_competing_retry_rejected_and_current_task_reloaded(panel):
    page = panel
    record = seed()
    section = open_tasks(page)
    button(page, "暂停自动更新").click()
    button(section, "重试清理").click()
    dialog = page.get_by_role("dialog")
    dialog.get_by_role("textbox").fill("wg-east")
    route = hold(page, RETRY, "POST", button(dialog, "确认重试清理").click)
    other_admin(page, "POST", RETRY, record)
    route.continue_()
    expect(dialog.get_by_role("alert")).to_contain_text("清理记录已更改")
    expect(button(dialog, "确认重试清理")).to_be_disabled()
    button(dialog, "取消").click()
    expect(section).to_contain_text("排队中")
    expect(button(section, "放弃清理")).to_have_count(0)
    with main.SessionLocal() as db:
        assert db.query(models.AgentTask).count() == 2


def test_lost_response_and_failed_read_require_fresh_state(panel):
    page = panel
    seed()
    section = open_tasks(page)
    button(page, "暂停自动更新").click()
    button(section, "重试清理").click()
    dialog = page.get_by_role("dialog")
    dialog.get_by_role("textbox").fill("wg-east")
    route = hold(page, RETRY, "POST", button(dialog, "确认重试清理").click)
    assert route.fetch().ok
    page.route("**" + ROOT, lambda request: request.abort(), times=1)
    route.abort()
    expect(dialog.get_by_role("alert")).to_contain_text("主控连接中断")
    expect(button(dialog, "确认重试清理")).to_be_disabled()
    button(dialog, "取消").click()
    expect(section.get_by_role("alert")).to_contain_text("当前显示上次读取的结果")
    expect(button(section, "重试清理")).to_be_disabled()
    expect(button(section, "放弃清理")).to_be_disabled()
    expect(page.locator(".activityRow")).to_have_count(2)
    button(section, "重试读取").click()
    expect(section).to_contain_text("排队中")
    expect(section.get_by_role("alert")).to_have_count(0)
    with main.SessionLocal() as db:
        assert db.query(models.AgentTask).count() == 2


def test_newer_version_found_while_confirming_prevents_submit(panel):
    page = panel
    record = seed()
    page.clock.install()
    section = open_tasks(page)
    button(section, "放弃清理").click()
    dialog = page.get_by_role("dialog")
    dialog.get_by_role("textbox").fill("wg-east")
    dialog.get_by_role("checkbox").check()
    confirm = button(dialog, "确认放弃清理")
    expect(confirm).to_be_enabled()
    other_admin(page, "POST", RETRY, record)
    with page.expect_response(write_to(ROOT, "GET")):
        page.clock.fast_forward(5100)
    expect(dialog.get_by_role("alert")).to_contain_text("清理记录已更改")
    expect(confirm).to_be_disabled()
    page.keyboard.press("Escape")
    expect(section).to_contain_text("排队中")
    expect(button(section, "放弃清理")).to_have_count(0)


def test_empty_cleanup_list_rechecks_less_often_and_honors_paging_and_pause(panel):
    page = panel
    page.clock.install()
    reads = []
    page.on("request", lambda request: reads.append(request.url) if request.url.endswith(ROOT) else None)
    section = open_tasks(page)
    expect(page.get_by_text("暂无任务。", exact=False)).to_be_visible()
    expect(section).to_have_count(0)
    seed("failed-first")
    for i in range(4):
        seed(f"gre-{i}", "pending", "gre")
    with main.SessionLocal.begin() as db:
        db.add_all([models.AgentTask(node_id=1, type="gre.status", status="succeeded") for _ in range(18)])
    with page.expect_response(write_to("/api/tasks?limit=20", "GET")):
        page.clock.fast_forward(5100)
    expect(page.locator(".activityRow")).to_have_count(20)
    assert len(reads) == 1
    with page.expect_response(write_to(ROOT, "GET")):
        page.clock.fast_forward(30000)
    rows = section.get_by_role("listitem")
    expect(rows).to_have_count(4)
    expect(rows.first).to_contain_text("failed-first")
    button(section, "查看全部").click()
    expect(rows).to_have_count(5)
    expect(button(section, "放弃清理")).to_have_count(1)
    button(section, "收起").click()
    expect(rows).to_have_count(4)
    button(page, "下一页").click()
    expect(page.locator(".activityRow")).to_have_count(3)
    page.clock.fast_forward(60000)
    assert len(reads) == 2
    with page.expect_response(write_to(ROOT, "GET")):
        button(page, "回到最新").click()
    button(page, "暂停自动更新").click()
    page.clock.fast_forward(60000)
    assert len(reads) == 3
    with page.expect_response(write_to(ROOT, "GET")):
        button(page, "刷新").click()
    assert len(reads) == 4
    with page.expect_response(write_to(ROOT, "GET")):
        button(page, "恢复自动更新").click()
    assert len(reads) == 5
