"""通过临时回环 HTTP 端口验证浏览器和主控路由。测试不启动 Agent。"""

import os
import re
import socket
from contextlib import contextmanager
from datetime import timedelta
from pathlib import Path
from threading import Thread
from urllib.parse import urlsplit

import pytest
import uvicorn
from playwright.sync_api import expect, sync_playwright

from http_fixtures import browser as browser, register
from link42_api import main, models
from link42_common.time import utc_now


@contextmanager
def serve_panel(app, *, lifespan="off"):
    # TestClient 已管理主控的生命周期。使用随机回环端口，由浏览器自行处理响应头和 Cookie。
    config = uvicorn.Config(app, lifespan=lifespan, log_config=None, access_log=False, proxy_headers=False)
    server = uvicorn.Server(config)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        thread = Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{listener.getsockname()[1]}"
        finally:
            server.should_exit = True
            thread.join(timeout=5)
            assert not thread.is_alive()


@pytest.fixture(scope="module")
def engine():
    with sync_playwright() as pw:
        name = os.environ.get("LINK42_TEST_BROWSER", "chromium")
        launcher = {"chromium": pw.chromium, "firefox": pw.firefox, "webkit": pw.webkit}[name]
        executable = os.environ.get("LINK42_TEST_CHROMIUM") if name == "chromium" else None
        instance = launcher.launch(executable_path=executable)
        try:
            yield instance
        finally:
            instance.close()


@pytest.fixture
def panel(browser, monkeypatch, request, engine):
    dist = Path(__file__).resolve().parents[1] / "apps" / "web" / "dist"
    assert (dist / "index.html").is_file(), "请先运行 npm run build --prefix apps/web"
    if main.settings.web_dist_dir:
        assert Path(main.settings.web_dist_dir).resolve() == dist, "LINK42_WEB_DIST_DIR 必须指向本次构建目录"
    else:
        monkeypatch.setattr(main, "app", browser.app)
        monkeypatch.setattr(main.settings, "web_dist_dir", str(dist))
        main.mount_web_panel()
    paired = getattr(request, "param", "paired") == "paired"
    if paired:
        register(browser, "杭州", "192.0.2.1", capabilities=["node_plugin.port_inventory"])
        register(browser, "上海", "192.0.2.2")
    browser.post("/api/auth/logout").raise_for_status()
    errors = []
    expiry = request.node.get_closest_marker("expires_session")
    expected_unauthorized = {"/api/auth/me", *(expiry.args if expiry else ())}
    expected_errors = [mark.args for mark in request.node.iter_markers("expects_http_error")]

    def check_response(response):
        url = urlsplit(response.url)
        actual = (response.request.method, url.path, response.status)
        if response.status >= 400 and actual in expected_errors:
            expected_errors.remove(actual)
            return
        if response.status >= 400 and not (response.status == 401 and url.path in expected_unauthorized):
            errors.append(f"{response.request.method} {url.path} {response.status}")

    with serve_panel(browser.app) as origin:
        page = engine.new_page(locale="zh-CN", timezone_id="Asia/Shanghai", service_workers="block")
        try:
            page.on("pageerror", lambda error: errors.append(error.name))
            page.on("response", check_response)
            page.route(lambda url: not url.startswith(origin + "/"), lambda route: route.abort())
            page.set_default_timeout(10000)
            page.goto(origin + "/")
            page.get_by_label("用户名", exact=True).fill("operator")
            page.get_by_label("密码", exact=True).fill("test-only")
            page.get_by_role("button", name="登录", exact=True).click()
            if paired:
                page.get_by_role("button", name="杭州 192.0.2.1 在线", exact=True).click()
            yield page
            assert not errors, errors
            assert not expected_errors, f"未收到预期错误 {expected_errors}"
        finally:
            page.context.close()


@pytest.mark.parametrize("panel", ["empty"], indirect=True)
def test_first_node_and_one_time_token(panel):
    page = panel
    page.set_viewport_size({"width": 375, "height": 812})
    page.get_by_text("接入第一个节点", exact=True).wait_for()
    page.get_by_role("button", name="设置", exact=True).click()
    dialog = page.get_by_role("dialog").last
    dialog.locator("[name=controller_url]").fill("https://controller.example.org")
    dialog.locator("[name=site_title]").fill("区域网络")
    dialog.get_by_role("button", name="保存设置").click()
    expect(page).to_have_title("区域网络")
    page.reload()
    expect(page).to_have_title("区域网络")
    page.locator(".welcomePanel button").click()
    expect(dialog.locator("[name=controller_url]")).to_have_value("https://controller.example.org")
    dialog.locator("[name=name]").fill("广州")
    dialog.locator("[name=endpoint_ip_draft]").fill("192.0.2.3")
    dialog.get_by_role("button", name="创建节点").click()
    token = dialog.locator(".agentCredentials .tokenBox").first
    command = dialog.locator(".agentCredentials .tokenBox").last
    expect(command).to_contain_text("https://controller.example.org")
    expect(command).to_contain_text("sudo env")
    original = token.inner_text()
    assert original and original not in command.inner_text()
    expect(command).to_contain_text("LINK42_AGENT_TOKEN_PROMPT=1")
    expect(command).not_to_contain_text("LINK42_AGENT_TOKEN=")
    dialog.get_by_label("节点系统").select_option("openwrt")
    expect(command).not_to_contain_text("sudo env")
    expect(command).to_contain_text("LINK42_AGENT_TOKEN_PROMPT=1")
    assert original not in command.inner_text()
    dialog.get_by_role("button", name="完成").click()
    assert original and original not in page.content()
    page.get_by_role("button", name="节点列表", exact=True).click()
    page.get_by_role("button", name="编辑节点 广州").click()
    dialog.get_by_role("button", name="凭据与删除").click()
    expect(token).to_have_count(0)
    dialog.get_by_role("button", name="轮换令牌").click()
    dialog.get_by_role("button", name="确认轮换").click()
    replacement = token.inner_text()
    assert replacement and replacement != original
    expect(command).to_contain_text("LINK42_AGENT_TOKEN_PROMPT=1")
    assert replacement not in command.inner_text()
    page.keyboard.press("Escape")
    expect(dialog).to_have_count(0)
    assert replacement not in page.content()


def test_offline_node_retirement(panel):
    page = panel
    with main.SessionLocal.begin() as db:
        db.get(models.Node, 2).last_seen_at = utc_now() - timedelta(days=2)
        db.add(models.WireGuardInterface(node_id=2, name="wg-old", runtime_status="running"))
        db.add(models.AgentTask(node_id=2, type="wireguard.delete_config", payload={}))
    page.reload()
    dialog = page.get_by_role("dialog")
    page.locator(".topologyFlowNode", has_text="上海").click()
    expect(dialog.get_by_role("button", name="查看退役选项")).to_be_visible()
    page.keyboard.press("Escape")
    page.set_viewport_size({"width": 375, "height": 812})
    page.get_by_role("button", name="节点列表", exact=True).click()
    page.get_by_role("button", name="上海 192.0.2.2 离线").click()
    dialog.get_by_role("button", name="查看退役选项").click()
    review = dialog.get_by_role("group", name="确认退役离线节点")
    expect(review.locator("dd")).to_have_text(["1", "0", "1"])
    name = review.get_by_role("textbox")
    confirm = review.get_by_role("button", name="确认退役", exact=True)
    name.fill("杭州")
    expect(confirm).to_be_disabled()
    review.get_by_role("button", name="取消").click()
    dialog.get_by_role("button", name="查看退役影响").click()
    expect(name).to_have_value("")
    name.fill("上海")
    confirm.click()
    expect(dialog).to_have_count(0)
    expect(page.get_by_role("button", name="编辑节点 上海")).to_have_count(0)
    expect(page.get_by_role("button", name="编辑节点 杭州")).to_be_visible()


def test_reduced_motion_and_collapsed_directory(panel):
    page = panel
    page.emulate_media(reduced_motion="reduce")
    page.get_by_role("button", name="返回概览").click()
    toggle = page.locator(".groupToggle").first
    toggle.click()
    expect(toggle).to_have_attribute("aria-expanded", "false")
    expect(page.get_by_role("button", name="编辑节点 杭州")).to_have_count(0)
    toggle.press("Enter")
    expect(page.get_by_role("button", name="编辑节点 杭州")).to_be_visible()
    page.get_by_role("button", name="放大", exact=True).click()
    page.get_by_role("button", name="设置", exact=True).click()
    expect(page.get_by_role("dialog")).to_be_visible()
    assert page.evaluate("document.getAnimations().length") == 0


@pytest.mark.parametrize("protocol", ["WireGuard", "GRE"])
def test_create_managed_link_and_monitor(panel, protocol):
    page = panel
    wireguard = protocol == "WireGuard"
    path = "/managed-links" if wireguard else "/connections/managed"
    if not wireguard:
        page.set_viewport_size({"width": 390, "height": 844})
    page.get_by_role("button", name="创建受管连接", exact=True).click()
    dialog = page.get_by_role("dialog").last
    dialog.get_by_role("button", name=re.compile("^" + protocol)).click()
    dialog.locator("[name=peer_node_id]").select_option(label="上海")
    values = {
        "local_interface_name": "to-east", "peer_interface_name": "to-west",
        "local_tunnel_ips": "10.42.0.1/30", "peer_tunnel_ips": "10.42.0.2/30",
    }
    if wireguard:
        values.update(
            local_listen_port="51001", peer_listen_port="51002",
            local_allowed_ips="10.42.0.2/32", peer_allowed_ips="10.42.0.1/32",
        )
    else:
        consent = dialog.locator("[name=risk_accepted]")
        expect(consent).not_to_be_checked()
        assert consent.evaluate("field => field.validity.valueMissing")
        consent.check()
    for field, value in values.items():
        dialog.locator(f'[name="{field}"]').fill(value)
    with page.expect_response(lambda r: r.url.endswith(path) and r.request.method == "POST") as result:
        dialog.locator('button[type="submit"]').click()
    assert result.value.ok, result.value.status
    page.reload()
    page.get_by_role("button", name=re.compile("杭州 to-east 上海 to-west")).click()
    expect(dialog.locator("[name=local_interface_name]")).to_have_value("to-east")
    expect(dialog.locator("[name=peer_interface_name]")).to_have_value("to-west")
    page.keyboard.press("Escape")
    page.get_by_role("button", name="链路监测", exact=True).click()
    direction = page.get_by_role("button", name="杭州 到 上海 的监测")
    direction.click()
    expect(dialog.locator("[name=target_host]")).to_have_value("10.42.0.2")
    dialog.locator("[name=interval_seconds]").fill("62")
    dialog.get_by_role("button", name="保存监测").click()
    page.get_by_text("链路监测已保存。").wait_for()
    page.reload()
    page.get_by_role("button", name="链路监测", exact=True).click()
    direction.click()
    dialog.get_by_role("button", name=re.compile("监测设置")).click()
    expect(dialog.locator("[name=interval_seconds]")).to_have_value("62")


def test_create_manual_config_and_confirm_plan(panel):
    page = panel
    page.get_by_role("button", name="手动创建连接", exact=True).click()
    dialog = page.get_by_role("dialog").last
    dialog.get_by_role("button", name=re.compile("^WireGuard")).click()
    for field, value in {
        "name": "wg-out", "tunnel_ips": "10.43.0.1/32", "listen_port": "51442",
        "private_key": "A" * 43 + "=", "peer_public_key": "B" * 43 + "=",
        "peer_allowed_ips": "10.43.0.2/32", "peer_persistent_keepalive": "0",
    }.items():
        dialog.locator(f'[name="{field}"]').fill(value)
    dialog.get_by_role("button", name="添加配置").click()
    expect(dialog.locator("[name=persistent_keepalive]")).to_have_value("0")
    dialog.get_by_role("button", name="部署与连接").click()
    dialog.get_by_role("button", name="生成部署计划").click()
    diff = dialog.locator("pre[aria-label=部署差异]")
    expect(diff).to_contain_text("ListenPort = 51442")
    expect(diff).not_to_contain_text("A" * 43)
    dialog.get_by_role("button", name="确认执行").click()
    page.get_by_text("部署任务已创建，等待 Agent 拉取执行。").wait_for()


def test_edit_port_and_logout(panel):
    page = panel
    page.get_by_role("button", name="打开插件").click()
    dialog = page.get_by_role("dialog").last
    dialog.get_by_role("tab", name=re.compile("端口台账")).click()
    dialog.get_by_label("端口号", exact=True).fill("23001")
    dialog.get_by_label("端口用途", exact=True).fill("初始用途")
    dialog.get_by_role("button", name="添加条目").click()
    purpose = dialog.get_by_label("TCP 23001 端口用途")
    expect(purpose).to_have_value("初始用途")
    purpose.fill("状态面板")
    with page.expect_response(lambda r: "/port-inventory/entries/" in r.url and r.request.method == "PATCH"):
        purpose.press("Enter")
    # 响应头到达时仍在读取正文。等待列表接受写入且关闭保护已经解除。
    expect(dialog.get_by_role("button", name="关闭", exact=True)).to_be_enabled()
    page.keyboard.press("Escape")
    expect(dialog).not_to_be_visible()
    page.get_by_role("button", name="打开插件").click()
    dialog.get_by_role("tab", name=re.compile("端口台账")).click()
    expect(purpose).to_have_value("状态面板")
    page.keyboard.press("Escape")
    page.get_by_role("button", name=re.compile("的账户菜单")).click()
    page.get_by_role("button", name="退出登录").click()
    expect(page.get_by_label("密码", exact=True)).to_have_value("")
    page.reload()
    expect(page.get_by_role("heading", name="登录控制台")).to_be_visible()
