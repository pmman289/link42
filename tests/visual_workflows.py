"""响应式控制台、导航、监测与只读任务中心。显式执行，截图只写到选定的测试目录。"""

from __future__ import annotations

import os
from pathlib import Path
import re

import pytest
from playwright.sync_api import expect

from browser_workflows import browser as browser, engine as engine, panel as panel
from link42_api import main
from network_records import sample_links, sample_nodes, sample_tasks


@pytest.fixture
def network(panel):
    panel.locator(".welcomePanel").wait_for()
    # 不创建真实网络接口。数据经本轮临时 SQLite、API、同源 HTTP 和浏览器按生产路径呈现。
    with main.SessionLocal.begin() as db:
        nodes = sample_nodes(db, 5)
        sample_links(db, nodes)
        sample_tasks(db, nodes)
    panel.emulate_media(reduced_motion="reduce")
    panel.reload()
    expect(panel.locator(".topologyFlowNode")).to_have_count(5)
    expect(panel.locator(".linkPreview .linkRow")).to_have_count(5)
    return panel


def check_layout(page, name: str, width: int, height: int) -> None:
    page.set_viewport_size({"width": width, "height": height})
    page.evaluate("document.fonts.ready")
    page.evaluate("new Promise(done => requestAnimationFrame(() => requestAnimationFrame(done)))")
    out = os.environ.get("LINK42_SCREENSHOTS")
    if out:
        page.screenshot(path=Path(out) / f"{name}-{width}.png", animations="disabled")
    # 拓扑和代码编辑器有自己的缩放与滚动，不把它们的内部滚动范围算作页面溢出。
    overflow = page.evaluate("""() => {
        const roots = ['html', 'body', '.app', '.workspaceContent', '.directoryBody', '.loginMain',
                       '.modalPanel', '.cardHeader', '.taskCenter', '.nodeProfile', '.nodeConnections',
                       '.networkStats', '.linkRow', '.linksList', '.topBar', '.taskFilters', '.taskPager',
                       '.activityRow', '.monitorFields', '.welcomePanel'];
        return [...document.querySelectorAll(roots.join(','))]
            .filter(el => el.clientWidth && el.scrollWidth > el.clientWidth + 1)
            .map(el => [el.className || el.nodeName, el.clientWidth, el.scrollWidth]);
    }""")
    assert not overflow, (name, width, overflow)


@pytest.mark.parametrize("panel", ["empty"], indirect=True)
def test_responsive_network_and_monitor(network):
    page = network
    expect(page.locator(".networkStats dd").first).to_have_text(re.compile(r"5\s*/\s*5"))
    for viewport in [(1440, 920), (1920, 1080), (1080, 720), (851, 660), (850, 640), (390, 844), (320, 568)]:
        check_layout(page, "overview", *viewport)
    page.get_by_role("button", name="切换到夜间模式").click()
    expect(page.locator("html")).to_have_attribute("data-theme", "dark")
    check_layout(page, "overview-dark", 1366, 840)
    check_layout(page, "overview-dark", 375, 812)
    page.get_by_role("button", name="链路监测", exact=True).click()
    expect(page.locator(".directionReading")).to_have_count(10)
    check_layout(page, "links-dark", 375, 812)
    page.get_by_role("button", name="切换到日间模式").click()
    for size in [(1366, 840), (851, 660), (320, 568)]:
        check_layout(page, "links", *size)
    page.get_by_role("button", name="杭州 到 上海 的监测").click()
    dialog = page.get_by_role("dialog")
    expect(dialog.locator(".monitorChart")).to_be_visible()
    check_layout(page, "monitor", 1366, 840)
    dialog.locator(".monitorSettingsToggle").click()
    expect(dialog.locator("[name=name]")).to_have_value("专线 1 · 上海")
    expect(dialog.locator("[name=retention_days]")).to_have_value("13")
    check_layout(page, "monitor-settings", 375, 812)
    dialog.locator("[name=interval_seconds]").fill("23")
    dialog.get_by_role("button", name="保存监测").click()
    page.get_by_text("链路监测已保存。").wait_for()
    page.keyboard.press("Escape")
    with main.SessionLocal() as db:
        monitor = db.get(main.models.LinkMonitor, 1)
        assert (monitor.name, monitor.retention_days, monitor.interval_seconds) == ("专线 1 · 上海", 13, 23)


@pytest.mark.parametrize("panel", ["empty"], indirect=True)
def test_queue_navigation_filters_and_privacy(network):
    page = network
    seen = []
    page.on("request", lambda req: seen.append(req.url))
    page.get_by_role("button", name="任务中心", exact=True).click()
    rows = page.locator(".activityRow")
    expect(rows).to_have_count(20)
    expect(rows.first).to_contain_text("#26")
    assert "task-never-render-this-payload" not in page.content()
    check_layout(page, "tasks", 1366, 840)
    page.get_by_role("button", name="暂停自动更新").click()
    page.get_by_role("button", name="刷新", exact=True).click()
    expect(page.get_by_role("button", name="恢复自动更新")).to_be_visible()
    page.get_by_role("button", name="下一页").click()
    expect(rows).to_have_count(6)
    expect(rows.first).to_contain_text("#6")
    page.get_by_role("button", name="上一页").click()
    expect(rows).to_have_count(20)
    page.get_by_label("按任务状态筛选").select_option("failed")
    expect(rows).to_have_count(4)
    page.get_by_label("按队列筛选").select_option("query")
    expect(rows).to_have_count(0)
    page.get_by_role("button", name="清除筛选").click()
    expect(rows).to_have_count(20)
    page.get_by_label("按节点筛选").select_option("1")
    expect(rows).to_have_count(6)
    page.get_by_label("任务编号", exact=True).fill("#26")
    page.get_by_label("任务编号", exact=True).press("Enter")
    expect(rows).to_have_count(1)
    rows.first.locator("summary").press("Enter")
    expect(rows.first.locator("dl")).to_contain_text("wireguard.apply_config")
    for size in [(1024, 768), (851, 660), (390, 844), (320, 568)]:
        check_layout(page, "task-details", *size)
    assert not any("/api/topology" in url for url in seen)
    page.get_by_role("button", name="查看节点").click()
    expect(page).to_have_url(re.compile(r"#nodes/1$"))
    expect(page.locator(".nodeTitle h2")).to_have_text("杭州")
    page.locator(".nodeConnections .connectionMonitor").first.wait_for()
    for size in [(1440, 920), (851, 660), (390, 844), (320, 568)]:
        check_layout(page, "node", *size)
    page.go_back()
    expect(page.locator("#tasks-title")).to_be_visible()
    page.go_forward()
    expect(page.locator(".nodeTitle h2")).to_have_text("杭州")
    page.get_by_role("button", name="节点列表", exact=True).click()
    page.get_by_label("搜索节点", exact=True).fill("2001:db8:42::3")
    page.get_by_label("搜索节点", exact=True).press("Enter")
    expect(page.locator(".nodeTitle h2")).to_have_text("南京")


@pytest.mark.parametrize("panel", ["empty"], indirect=True)
def test_login_help_keyboard_and_small_screens(panel):
    page = panel
    page.emulate_media(reduced_motion="reduce")
    page.locator(".welcomePanel").wait_for()
    check_layout(page, "first-run", 1366, 840)
    check_layout(page, "first-run", 375, 812)
    account = page.get_by_role("button", name="operator 的账户菜单")
    account.press("Enter")
    page.keyboard.press("Escape")
    expect(account).to_be_focused()
    account.click()
    page.get_by_role("button", name="退出登录").click()
    page.locator(".loginPanel").wait_for()
    page.locator(".networkGlobe canvas:last-child").wait_for(state="attached")
    for size in [(1440, 920), (1024, 768), (851, 660), (850, 768), (390, 844), (320, 568), (568, 320)]:
        check_layout(page, "login", *size)
    page.locator(".loginHelp summary").press("Enter")
    expect(page.get_by_text("initial-admin-password", exact=True)).to_be_visible()
    page.get_by_role("button", name="显示密码").click()
    expect(page.get_by_label("密码", exact=True)).to_have_attribute("type", "text")
    page.get_by_role("button", name="隐藏密码").click()
    expect(page.get_by_label("密码", exact=True)).to_have_attribute("type", "password")
    page.get_by_role("button", name="切换到夜间模式").click()
    check_layout(page, "login-dark", 1366, 840)
    check_layout(page, "login-dark", 375, 812)
    page.reload()
    expect(page.locator(".loginPanel")).to_be_visible()
    expect(page.locator("html")).to_have_attribute("data-theme", "dark")
