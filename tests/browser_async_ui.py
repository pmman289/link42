"""延迟或中断回环主控的响应，检查表单、弹窗和会话在请求交错时的行为。"""

import re
from secrets import token_urlsafe

import pytest
from playwright.sync_api import expect

from browser_plugins import PluginTasks, bird_file, confirmation, select_node
from browser_web_forms import button, write_to
from browser_workflows import browser as browser, engine as engine, panel as panel
from http_fixtures import register
from link42_api import main, models
from test_import_paths import candidate, scan


def hold(page, path, method, trigger):
    """保留单次请求，测试可选择放行、延迟真实响应或模拟断网。"""
    pending = []
    page.route("**" + path, lambda route: pending.append(route), times=1)
    with page.expect_request(lambda request: request.url.endswith(path) and request.method == method):
        trigger()
    # 浏览器的 request 事件会先于 route 回调；在检查请求体前确认提交状态已经呈现。
    expect(button(page, "导入中" if path.endswith("/import") else "关闭")).to_be_disabled()
    route, = pending
    return route


@pytest.fixture
def import_agent(browser):
    agent = register(browser, "杭州", capabilities=["wg_quick_import", "node_plugin.bird"])
    scan(browser, agent, candidate())
    return agent


@pytest.mark.parametrize("panel", ["empty"], indirect=True)
@pytest.mark.parametrize("during", ["bird", "token", "closed", "none"])
def test_import_only_opens_details_in_unchanged_workspace(import_agent, panel, browser, during):
    page = panel
    select_node(page, "杭州")
    page.locator(".candidateToggle").click()
    path = "/api/nodes/1/wireguard/import"
    route = hold(page, path, "POST", button(page, "导入").click)
    result = route.fetch()
    assert result.ok
    dialog = page.get_by_role("dialog")
    if during == "bird":
        tasks = PluginTasks(page, browser, import_agent, "bird")
        original = "router id 192.0.2.1;"
        resource = bird_file("bird.conf", original)
        task = tasks.claim("list", button(page, "打开插件").click)
        tasks.report(task, {"files": [resource]})
        task = tasks.claim("read", dialog.get_by_text("bird.conf", exact=True).click,
                           resource_key=resource["resource_key"])
        tasks.report(task, {**resource, "content": original})
        editor = dialog.get_by_label("配置内容")
        expect(editor).to_have_text(original)
        editor.press("Control+a")
        draft = "router id 192.0.2.8;"
        page.keyboard.insert_text(draft)
        expect(button(dialog, "保存并刷新 (1)")).to_be_enabled()
    elif during == "token":
        button(page, "编辑节点").click()
        button(dialog, "凭据与删除").click()
        button(dialog, "轮换令牌").click()
        button(dialog, "确认轮换").click()
        token = dialog.locator(".agentCredentials .tokenBox").first
        original_token = token.inner_text()
        assert original_token
    elif during == "closed":
        button(page, "设置").click()
        button(dialog, "关闭").click()

    route.fulfill(response=result)
    expect(page.get_by_text("已导入 wg0，当前仍为观察记录。")).to_be_visible()
    expect(page.locator(".connectionOpen", has_text="wg0")).to_have_count(1)
    if during == "bird":
        expect(editor).to_have_text(draft)
        with confirmation(page, "是否放弃"):
            button(dialog, "关闭").click()
        expect(editor).to_have_text(draft)
    elif during == "token":
        expect(token).to_have_text(original_token)
    elif during == "closed":
        expect(dialog).to_have_count(0)
    else:
        expect(button(dialog, "接管导入配置")).to_be_visible()


def test_node_save_keeps_submitted_endpoint_and_topology_address(panel):
    page = panel
    button(page, "编辑节点").click()
    dialog = page.get_by_role("dialog")
    first = dialog.get_by_label("入口地址 1", exact=True)
    draft = dialog.get_by_label("新增入口地址", exact=True)
    topology = dialog.get_by_role("combobox", name="拓扑展示地址")
    save = button(dialog, "保存节点")
    first.fill("192.0.2.11")
    draft.fill("second.example.org")
    topology.fill("topology.example.org")
    path = "/api/nodes/1"
    failed = hold(page, path, "PATCH", save.click)
    failed.abort()
    expect(save).to_be_enabled()
    expect(first).to_have_value("192.0.2.11")
    expect(draft).to_have_value("second.example.org")
    expect(dialog.locator("[name=topology_endpoint]")).to_have_value("topology.example.org")
    route = hold(page, path, "PATCH", save.click)
    response = route.fetch()
    assert response.ok
    assert response.json()["endpoint_ips"] == ["192.0.2.11", "second.example.org"]
    assert response.json()["topology_endpoint"] == "topology.example.org"
    # react-select 禁用后会把搜索框移出无障碍树，同时检查实际的可编辑控件和提交字段。
    for item in [first, draft, dialog.locator(".endpointSelect input[role=combobox]"),
                 dialog.locator("[name=topology_endpoint]"), dialog.locator("[name=region]")]:
        expect(item).to_be_disabled()
    route.fulfill(response=response)
    expect(draft).to_have_value("")
    expect(dialog.get_by_label("入口地址 2", exact=True)).to_have_value("second.example.org")
    first.fill("192.0.2.12")
    with page.expect_response(write_to(path, "PATCH")) as saved:
        save.click()
    assert saved.value.json()["endpoint_ips"] == ["192.0.2.12", "second.example.org"]
    assert saved.value.json()["topology_endpoint"] == "topology.example.org"


def test_node_poll_keeps_a_manually_entered_topology_draft(panel):
    page = panel
    button(page, "编辑节点").click()
    dialog = page.get_by_role("dialog")
    topology = dialog.get_by_role("combobox", name="拓扑展示地址")
    topology.fill("editor.example.org")
    topology.press("Tab")
    with main.SessionLocal.begin() as db:
        node = db.get(models.Node, 1)
        node.name = "杭州-新状态"
        node.topology_endpoint = "external.example.org"
    expect(dialog.locator(".modalHeader")).to_contain_text("杭州-新状态", timeout=12000)
    expect(dialog.locator("[name=topology_endpoint]")).to_have_value("editor.example.org")


PORTS = "/api/nodes/1/port-inventory"


def open_ports(page):
    button(page, "打开插件").click()
    dialog = page.get_by_role("dialog", name="节点插件")
    dialog.get_by_role("tab", name=re.compile("端口台账")).click()
    return dialog


def check_write_lock(page, dialog):
    expect(button(dialog, "关闭")).to_be_disabled()
    expect(dialog.get_by_role("tab", name=re.compile("BIRD"))).to_be_disabled()
    page.keyboard.press("Escape")
    expect(dialog).to_be_visible()


@pytest.mark.parametrize("leave", ["close", "plugin", "page", "history"])
def test_purpose_blur_retains_failed_update_on_immediate_navigation(panel, leave):
    page = panel
    with main.SessionLocal.begin() as db:
        db.add_all(models.PortInventoryEntry(node_id=1, protocol="TCP", port=p, purpose="原用途")
                   for p in range(23001, 23012))
    dialog = open_ports(page)
    close = button(dialog, "关闭")
    bird = dialog.get_by_role("tab", name=re.compile("BIRD"))
    next_page = button(dialog, "下一页")
    purpose = dialog.get_by_label("TCP 23001 端口用途")
    purpose.fill("尚未同步")
    path = PORTS + "/entries/1"
    trigger = {"close": close.click, "plugin": bird.click, "page": next_page.click, "history": page.go_back}[leave]
    route = hold(page, path, "PATCH", trigger)
    assert route.request.post_data_json == {"purpose": "尚未同步"}
    check_write_lock(page, dialog)
    expect(next_page).to_be_disabled()
    expect(dialog.get_by_label("搜索端口台账")).to_be_disabled()
    expect(page).to_have_url(re.compile("#nodes/1$"))
    route.abort()
    error = dialog.get_by_role("alert")
    expect(error).to_contain_text("保存 TCP 23001 用途失败，已保留输入")
    expect(purpose).to_have_value("尚未同步")
    with confirmation(page, "端口台账有未保存"):
        close.click()
    expect(purpose).to_have_value("尚未同步")
    next_page.click()
    expect(purpose).to_have_count(0)
    button(dialog, "上一页").click()
    expect(purpose).to_have_value("尚未同步")
    expect(error).to_be_visible()
    with page.expect_response(write_to(path, "PATCH")) as saved:
        purpose.press("Enter")
    assert saved.value.json()["purpose"] == "尚未同步"
    expect(error).to_have_count(0)
    close.click()
    expect(dialog).to_have_count(0)
    open_ports(page)
    expect(purpose).to_have_value("尚未同步")


def test_port_range_add_and_delete_keep_dialog_until_settled(panel):
    page = panel
    dialog = open_ports(page)
    start = dialog.get_by_label("起始端口")
    end = dialog.get_by_label("结束端口")
    start.fill("23000")
    end.fill("23099")
    save_range = button(dialog, "保存范围")
    route = hold(page, PORTS + "/range", "PUT", save_range.click)
    check_write_lock(page, dialog)
    route.abort()
    expect(dialog.get_by_role("alert")).to_contain_text("保存端口范围失败")
    expect(start).to_have_value("23000")
    expect(end).to_have_value("23099")
    with confirmation(page, "是否立即扫描"):
        with page.expect_response(write_to(PORTS + "/range", "PUT")):
            save_range.click()
        expect(save_range).to_be_enabled()
    expect(dialog.get_by_role("alert")).to_have_count(0)
    port = dialog.get_by_label("端口号", exact=True)
    purpose = dialog.get_by_label("端口用途", exact=True)
    port.fill("23001")
    purpose.fill("新条目")
    add = button(dialog, "添加条目")
    route = hold(page, PORTS + "/entries", "POST", add.click)
    check_write_lock(page, dialog)
    route.abort()
    expect(dialog.get_by_role("alert")).to_contain_text("添加端口条目失败")
    expect(port).to_have_value("23001")
    expect(purpose).to_have_value("新条目")
    add.click()
    row = dialog.get_by_label("TCP 23001 端口用途")
    expect(row).to_have_value("新条目")
    expect(dialog.get_by_role("alert")).to_have_count(0)
    button(dialog, "删除 TCP 23001 记录").click()
    remove = button(dialog, "确认删除")
    route = hold(page, PORTS + "/entries/1", "DELETE", remove.click)
    check_write_lock(page, dialog)
    route.abort()
    expect(dialog.get_by_role("alert")).to_contain_text("删除 TCP 23001 记录失败")
    expect(remove).to_be_enabled()
    expect(row).to_have_value("新条目")
    remove.click()
    expect(row).to_have_count(0)
    button(dialog, "关闭").click()
    expect(dialog).to_have_count(0)


@pytest.fixture
def port_agent(browser):
    return register(browser, "杭州", capabilities=["node_plugin.port_inventory"])


@pytest.mark.parametrize("panel", ["empty"], indirect=True)
def test_registering_a_scan_result_locks_navigation_until_the_entry_is_saved(port_agent, panel, browser):
    page = panel
    select_node(page, "杭州")
    dialog = open_ports(page)
    dialog.get_by_label("起始端口").fill("23000")
    dialog.get_by_label("结束端口").fill("23099")
    tasks = PluginTasks(page, browser, port_agent, "port-inventory")
    scan_id = tasks.claim("scan", button(dialog, "扫描占用").click, range_start=23000, range_end=23099)
    expect(button(dialog, "关闭")).to_be_enabled()
    tasks.report(scan_id, {"ports": [{"protocol": "TCP", "port": 23042, "source": "scan"}]})
    add = button(dialog, "登记")
    route = hold(page, PORTS + "/entries", "POST", add.click)
    check_write_lock(page, dialog)
    route.abort()
    expect(dialog.get_by_role("alert")).to_contain_text("登记 TCP 23042 记录失败")
    add.click()
    expect(button(dialog, "已登记")).to_be_disabled()
    expect(dialog.get_by_role("alert")).to_have_count(0)
    expect(dialog.get_by_label("TCP 23042 端口用途")).to_be_visible()
    expect(button(dialog, "关闭")).to_be_enabled()


def test_port_queued_clear_undo_and_keyboard_tab_switch(panel):
    page = panel
    page.set_viewport_size({"width": 375, "height": 812})
    with main.SessionLocal.begin() as db:
        db.add(models.PortInventoryEntry(node_id=1, protocol="UDP", port=52000, purpose="原用途"))
    dialog = open_ports(page)
    purpose = dialog.get_by_label("UDP 52000 端口用途")
    path = PORTS + "/entries/1"
    purpose.fill("已保存版本")
    first = hold(page, path, "PATCH", lambda: purpose.press("Enter"))
    response = first.fetch()
    assert response.ok
    purpose.fill("尚未提交的第三次输入")
    purpose.press("Escape")
    expect(purpose).to_have_value("已保存版本")
    purpose.clear()
    purpose.press("Tab")
    later = hold(page, path, "PATCH", lambda: first.fulfill(response=response))
    assert later.request.post_data_json == {"purpose": ""}
    check_write_lock(page, dialog)
    later.abort()
    expect(dialog.get_by_role("alert")).to_contain_text("保存 UDP 52000 用途失败")
    expect(purpose).to_have_value("")
    assert dialog.evaluate("panel => panel.scrollWidth <= panel.clientWidth")
    ports = dialog.get_by_role("tab", name=re.compile("端口台账"))
    with confirmation(page, "端口台账有未保存"):
        ports.press("ArrowLeft")
    expect(ports).to_have_attribute("aria-selected", "true")
    purpose.press("Escape")
    expect(purpose).to_have_value("已保存版本")
    expect(dialog.get_by_role("alert")).to_have_count(0)
    ports.press("ArrowLeft")
    bird = dialog.get_by_role("tab", name=re.compile("BIRD"))
    expect(bird).to_be_focused()
    expect(bird).to_have_attribute("aria-selected", "true")
    page.keyboard.press("Escape")
    expect(dialog).to_have_count(0)


POLL_PATHS = ("/api/nodes", "/api/nodes/1/connections", "/api/topology")


@pytest.mark.expires_session(PORTS + "/entries/1", *POLL_PATHS)
def test_queued_purpose_never_submits_under_an_expired_session(panel):
    page = panel
    with main.SessionLocal.begin() as db:
        db.add(models.PortInventoryEntry(node_id=1, protocol="UDP", port=52000, purpose="原用途"))
    dialog = open_ports(page)
    purpose = dialog.get_by_label("UDP 52000 端口用途")
    path = PORTS + "/entries/1"
    submitted = []
    page.on("request", lambda request: submitted.append(request.post_data_json)
            if request.url.endswith(path) and request.method == "PATCH" else None)
    purpose.fill("已发出")
    first = hold(page, path, "PATCH", lambda: purpose.press("Enter"))
    purpose.fill("仍在排队")
    purpose.press("Enter")
    # 只清除临时浏览器上下文的会话，令在途请求从回环主控收到真实的 401。
    page.context.clear_cookies()
    denied = first.fetch(headers={"Cookie": ""})
    assert denied.status == 401
    first.fulfill(response=denied)
    expect(page.locator("#login-user")).to_be_visible()
    page.get_by_label("密码", exact=True).fill("test-only")
    button(page, "登录").click()
    expect(page.locator(".nodeTitle h2")).to_have_text("杭州")
    open_ports(page)
    expect(purpose).to_have_value("原用途")
    assert submitted == [{"purpose": "已发出"}]


@pytest.mark.expires_session(*POLL_PATHS)
def test_expired_session_does_not_block_login_while_password_response_is_late(panel):
    page = panel
    button(page, "设置").click()
    dialog = page.get_by_role("dialog")
    dialog.locator("[name=controller_url]").fill("https://console.example.org")
    password = token_urlsafe(20)
    dialog.locator("[name=new_password]").fill(password)
    path = "/api/settings"
    old = hold(page, path, "PATCH", button(dialog, "保存设置").click)
    # 真实改密撤销当前会话，等待回环主控拒绝下一次后台轮询。
    with page.expect_response(
        lambda result: result.url.endswith(POLL_PATHS) and result.status == 401, timeout=12000,
    ):
        response = old.fetch()
        assert response.ok
    expect(page.locator("#login-user")).to_be_visible(timeout=12000)
    page.get_by_label("密码", exact=True).fill(password)
    with page.expect_response(write_to("/api/auth/login")) as signed_in:
        button(page, "登录").click()
    assert signed_in.value.ok
    button(page, "设置").click()
    dialog.locator("[name=site_title]").fill("新会话标题")
    new = hold(page, path, "PATCH", button(dialog, "保存设置").click)
    with page.expect_response(write_to(path, "PATCH")):
        old.fulfill(response=response)
    expect(button(dialog, "保存中…")).to_be_disabled()
    expect(button(dialog, "关闭")).to_be_disabled()
    new.continue_()
    expect(page).to_have_title("新会话标题")
    expect(dialog).to_have_count(0)
    expect(page.locator("#login-user")).to_have_count(0)


@pytest.mark.expects_http_error("PUT", PORTS + "/range", 412)
def test_stale_port_range_preserves_draft_and_newer_setting(panel):
    page = panel
    dialog = open_ports(page)
    start = dialog.get_by_label("起始端口")
    end = dialog.get_by_label("结束端口")
    start.fill("23000")
    end.fill("23099")
    save = button(dialog, "保存范围")
    with confirmation(page, "是否立即扫描"):
        with page.expect_response(write_to(PORTS + "/range", "PUT")) as first:
            save.click()
        expect(save).to_be_enabled()
    version = first.value.headers["x-link42-revision"]
    other = {"range_start": 24000, "range_end": 24999}
    assert page.request.put(first.value.url, headers={"X-Link42-CSRF": "1"}, data=other).ok
    end.fill("23100")
    with page.expect_response(write_to(PORTS + "/range", "PUT")) as conflict:
        save.click()
    assert conflict.value.request.headers["x-link42-if-revision"] == version
    assert conflict.value.status == 412
    expect(dialog.get_by_role("alert")).to_contain_text("已保留输入")
    expect(end).to_have_value("23100")
    assert page.request.get(first.value.url.removesuffix("/range")).json()["setting"] == other
