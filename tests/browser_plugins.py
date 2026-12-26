"""浏览器操作真实主控。临时 HTTP 客户端只领取任务并合成协议 v1 回报，不执行节点动作。"""

from contextlib import contextmanager
from hashlib import sha256
import os
from pathlib import Path
import re
from secrets import token_hex

import pytest
from playwright.sync_api import expect

from browser_accessibility import audit, axe_script as axe_script
from browser_web_forms import button, write_to
from browser_workflows import browser as browser, engine as engine, panel as panel
from http_fixtures import register
from link42_api import main, models


pytestmark = pytest.mark.parametrize("panel", ["empty"], indirect=True)


@pytest.fixture(autouse=True)
def nodes(browser):
    # 在 panel 退出测试客户端的管理会话前，注册具有不同插件能力的两端。
    common = ["middleware.udp2raw.icmp", "node_plugin.port_inventory"]
    return (
        register(browser, "杭州", "192.0.2.1", capabilities=[*common, "node_plugin.bird"]),
        register(browser, "上海", "2001:db8:42::2", capabilities=common),
    )


def select_node(page, name):
    page.emulate_media(reduced_motion="reduce")
    page.set_viewport_size({"width": 1440, "height": 1024})
    page.get_by_role("button", name=re.compile(f"^{name} .*在线$")).click()
    expect(page.locator(".nodeTitle h2")).to_have_text(name)


def screenshot(page, name):
    out = os.environ.get("LINK42_SCREENSHOTS")
    if out:
        page.evaluate("document.fonts.ready")
        expect(page.locator(".toast")).to_have_count(0, timeout=8000)
        page.screenshot(path=Path(out) / f"link42-{name}.png", animations="disabled")


@contextmanager
def confirmation(page, expected, *, accept=False):
    prompts = []

    def decide(dialog):
        prompts.append(dialog.message)
        if accept:
            dialog.accept()
        else:
            dialog.dismiss()

    page.once("dialog", decide)
    yield
    assert len(prompts) == 1 and expected in prompts[0]


class PluginTasks:
    """按浏览器请求与领取任务的编号匹配，避免将回报交给其它异步操作。"""

    def __init__(self, page, browser, node, plugin):
        self.page, self.browser, self.node, self.plugin = page, browser, node, plugin

    def claim(self, action, trigger, **payload):
        node_id = self.node["node_id"]
        path = f"/api/nodes/{node_id}/plugins/{self.plugin}/{action}"
        with self.page.expect_response(write_to(path)) as created:
            trigger()
        task, = self.browser.post("/api/agent/tasks/poll", json=self.node).raise_for_status().json()["tasks"]
        assert task["id"] == created.value.json()["task_id"]
        assert task["type"] == f"node_plugin.{self.plugin.replace('-', '_')}.{action}"
        assert task["payload"] == {**payload, "node_id": node_id, "plugin_type": self.plugin, "action": action}
        return task["id"]

    def report(self, task_id, result, *, status="succeeded"):
        response = self.browser.post(f"/api/agent/tasks/{task_id}/result", json={
            "node_id": self.node["node_id"], "token": self.node["token"], "status": status, "result": result,
        }).raise_for_status()
        assert response.json() == {"status": "recorded"}


def test_managed_icmp_link_preserves_ipv6_server_and_secret(panel, axe_script):
    page = panel
    select_node(page, "杭州")
    button(page, "创建受管连接").click()
    dialog = page.get_by_role("dialog")
    dialog.get_by_role("button", name=re.compile("^WireGuard")).click()
    dialog.locator("[name=peer_node_id]").select_option(label="上海")
    dialog.get_by_label("中间层类型").select_option("udp2raw")
    expect(dialog.locator("[name=mtu]")).to_have_value("1300")
    for side in ("local", "peer"):
        expect(dialog.locator(f"[name={side}_endpoint_port]")).not_to_be_editable()
    server = "2001:db8:42::2"
    for field, value in {
        "local_interface_name": "wg-sh", "peer_interface_name": "wg-hz",
        "local_tunnel_ips": "10.42.0.1/32", "peer_tunnel_ips": "10.42.0.2/32",
        "local_listen_port": "51001", "peer_listen_port": "51002",
        "udp2raw_server_connect_host": server, "udp2raw_server_listen_port": "51002",
        "udp2raw_client_listen_port": "23001",
    }.items():
        dialog.locator(f"[name={field}]").fill(value)

    # 同一个数值在 UDP 模式下发生占用冲突，在 ICMP 模式下只是会话标识。
    mode = dialog.locator("[name=udp2raw_raw_mode]")
    expect(dialog).to_contain_text("放行服务端的 TCP 监听端口")
    mode.select_option("udp")
    expect(dialog).to_contain_text("放行服务端的 UDP 监听端口")
    create = button(dialog, "创建并启动双方连接")
    create.click()
    expect(dialog.locator("[name=peer_listen_port]")).to_be_focused()
    expect(dialog.locator(".fieldError:visible")).to_contain_text("UDP 模式下")
    mode.select_option("icmp")
    expect(dialog).to_contain_text("ICMPv6 Echo")
    expect(dialog).to_contain_text("入口防火墙区域允许对应的 Echo 请求")
    expect(dialog).not_to_contain_text("放行服务端")
    password = dialog.locator("[name=udp2raw_password]")
    secret = token_hex(16)
    password.fill(secret)
    with page.expect_response(write_to("/api/nodes/1/wireguard/managed-links")) as created:
        create.click()
    assert created.value.ok
    assert secret not in created.value.text()
    expect(button(dialog, "保存并下发双方配置")).to_be_enabled()
    expect(password).to_have_value("")
    expect(mode).to_have_value("icmp")
    expect(dialog.locator("[name=udp2raw_server_forward_port]")).to_have_value("")
    assert created.value.request.post_data_json["udp2raw"]["server_forward_port"] is None
    with main.SessionLocal() as db:
        initial = db.query(models.AgentTask).filter_by(node_id=2, type="middleware.udp2raw.apply").one()
        assert initial.payload["remote_port"] == 51002
    dialog.locator("[name=peer_listen_port]").fill("51003")
    dialog.locator("[name=udp2raw_client_listen_port]").fill("23002")
    path = f"/api/wireguard/configs/{created.value.json()['local_interface']['id']}/managed-link"
    with page.expect_response(write_to(path, "PATCH")) as saved:
        button(dialog, "保存并下发双方配置").click()
    assert saved.value.request.post_data_json["udp2raw"]["password"] is None
    assert saved.value.request.post_data_json["udp2raw"]["server_forward_port"] is None
    data = saved.value.json()
    assert data["middleware"]["has_password"] and "password" not in data["middleware"]
    assert data["local_peer"]["endpoint_host"] == "127.0.0.1"
    assert data["local_peer"]["endpoint_port"] == 23002
    assert data["peer_peer"]["endpoint_host"] is None
    assert secret not in saved.value.text()
    # 仅读取临时主控的未领取任务，不启动安装程序、Agent 或网络接口。
    with main.SessionLocal() as db:
        client, listener = db.query(models.AgentTask).filter_by(
            type="middleware.udp2raw.apply", status="pending",
        ).order_by(models.AgentTask.node_id)
        for task, role in ((client, "client"), (listener, "server")):
            assert task.payload["mode"] == role and task.payload["raw_mode"] == "icmp"
            assert task.payload["password"] == secret
        assert client.payload["listen_port"] == 23002
        assert client.payload["remote_host"] == listener.payload["listen_host"] == server
        assert client.payload["remote_port"] == listener.payload["listen_port"] == 51002
        assert listener.payload["remote_port"] == 51003
    page.reload()
    select_node(page, "上海")
    page.locator(".connectionOpen", has_text="wg-hz").click()
    expect(mode).to_have_value("icmp")
    expect(dialog.locator("[name=udp2raw_server_side]")).to_have_value("local")
    expect(dialog).to_contain_text("入口防火墙区域允许对应的 Echo 请求")
    expect(dialog).not_to_contain_text("放行服务端")
    expect(dialog.locator("[name=udp2raw_server_connect_host]")).to_have_value(server)
    expect(dialog.locator("[name=udp2raw_client_listen_port]")).to_have_value("23002")
    expect(password).to_have_value("")
    page.set_viewport_size({"width": 1440, "height": 1200})
    button(dialog, "字段说明").click()
    button(dialog, "中间层").click()
    expect(mode).to_be_in_viewport()
    screenshot(page, "icmp-link")
    audit(page, axe_script, "icmp-link")


def test_scan_results_require_explicit_registration_by_protocol(panel, browser, nodes, axe_script):
    page = panel
    select_node(page, "上海")
    tasks = PluginTasks(page, browser, nodes[1], "port-inventory")
    button(page, "打开插件").click()
    dialog = page.get_by_role("dialog")
    start = dialog.get_by_label("起始端口")
    end = dialog.get_by_label("结束端口")
    start.fill("51000")
    end.fill("50999")
    save = button(dialog, "保存范围")
    save.click()
    expect(page.get_by_text(re.compile("端口范围必须填写"))).to_be_visible()
    end.fill("51999")
    with confirmation(page, "是否立即扫描", accept=True):
        task = tasks.claim("scan", save.click, range_start=51000, range_end=51999)
    expect(start).to_be_disabled()
    tasks.report(task, {"ports": [
        {"protocol": "TCP", "port": 51820, "source": "scan", "detected_process": "nginx", "detected_source": "socket"},
        {"protocol": "UDP", "port": 51820, "source": "scan", "detected_process": "wireguard", "detected_source": "wg:wg-sh"},
    ], "truncated": True})
    expect(dialog).to_contain_text("扫描结果不完整")
    expect(dialog).to_contain_text("暂无端口记录")
    results = dialog.locator(".portInventoryScanRow")
    udp = results.filter(has_text="UDP")
    with page.expect_response(write_to("/api/nodes/2/port-inventory/entries")) as added:
        button(udp, "登记").click()
    expect(button(udp, "已登记")).to_be_disabled()
    expect(button(results.filter(has_text="TCP"), "登记")).to_be_enabled()
    purpose = dialog.get_by_label("UDP 51820 端口用途")
    expect(purpose).to_have_value("")
    purpose.fill("杭州专线")
    with page.expect_response(write_to(f"/port-inventory/entries/{added.value.json()['id']}", "PATCH")):
        purpose.press("Tab")
    screenshot(page, "port-inventory")
    audit(page, axe_script, "port-inventory")
    purpose.fill("撤销此编辑")
    purpose.press("Escape")
    expect(purpose).to_have_value("杭州专线")
    start.fill("51001")
    expect(results).to_have_count(0)
    with confirmation(page, "端口台账有未保存"):
        page.keyboard.press("Escape")
    expect(start).to_have_value("51001")
    with confirmation(page, "端口台账有未保存", accept=True):
        page.keyboard.press("Escape")
    button(page, "打开插件").click()
    expect(start).to_have_value("51000")
    expect(end).to_have_value("51999")
    expect(dialog.locator(".portInventoryRow")).to_have_count(1)
    expect(purpose).to_have_value("杭州专线")
    page.set_viewport_size({"width": 375, "height": 812})
    search = dialog.get_by_label("搜索端口台账")
    search.fill("TCP")
    expect(dialog).to_contain_text("没有匹配的端口记录")
    search.fill("wg-sh")
    button(dialog, "删除 UDP 51820 记录").click()
    button(dialog, "取消").click()
    expect(purpose).to_be_visible()
    button(dialog, "删除 UDP 51820 记录").click()
    button(dialog, "确认删除").click()
    expect(dialog).to_contain_text("没有匹配的端口记录")
    search.clear()
    expect(dialog).to_contain_text("暂无端口记录")
    again = tasks.claim("scan", button(dialog, "扫描占用").click, range_start=51000, range_end=51999)
    tasks.report(again, {"ports": [], "partial": True, "truncated": False})
    expect(dialog).to_contain_text("未列出的端口仍可能被占用")
    expect(dialog).to_contain_text("本次扫描未返回占用记录")


def test_port_range_and_manual_entry_drafts_guard_plugin_navigation(panel):
    page = panel
    select_node(page, "上海")
    button(page, "打开插件").click()
    dialog = page.get_by_role("dialog", name="节点插件")
    bird = dialog.get_by_role("tab", name=re.compile("BIRD"))
    close = button(dialog, "关闭")
    start = dialog.get_by_label("起始端口")
    end = dialog.get_by_label("结束端口")
    protocol = dialog.get_by_label("传输协议", exact=True)
    port = dialog.get_by_label("端口号", exact=True)
    purpose = dialog.get_by_label("端口用途", exact=True)

    end.fill("23999")
    with confirmation(page, "端口台账有未保存"):
        bird.click()
    expect(end).to_have_value("23999")
    start.fill("23000")
    protocol.select_option("UDP")
    with confirmation(page, "是否立即扫描"):
        button(dialog, "保存范围").click()
        expect(button(dialog, "保存范围")).to_be_enabled()
    # 保存范围不能顺带清除只改过协议的登记草稿。
    with confirmation(page, "端口台账有未保存"):
        close.click()
    expect(protocol).to_have_value("UDP")
    protocol.select_option("TCP")
    purpose.fill("专线")
    with confirmation(page, "端口台账有未保存"):
        bird.click()
    expect(purpose).to_have_value("专线")
    purpose.clear()
    port.fill("23001")
    with confirmation(page, "端口台账有未保存"):
        close.click()
    expect(port).to_have_value("23001")
    start.fill("23002")
    button(dialog, "添加条目").click()
    expect(dialog.get_by_label("TCP 23001 端口用途")).to_be_visible()
    expect(port).to_have_value("")
    # 登记成功也不能清除未保存的范围，手动改回已保存值后可直接离开。
    with confirmation(page, "端口台账有未保存"):
        bird.click()
    start.fill("23000")
    bird.click()
    expect(bird).to_have_attribute("aria-selected", "true")
    close.click()
    expect(dialog).to_have_count(0)


def bird_file(name, content):
    path = "/etc/bird/" + name
    return {
        "name": name, "resource_key": path, "path": path, "mtime": "2026-01-02T00:00:00Z",
        "sha256": sha256(content.encode()).hexdigest(), "size": len(content.encode()),
        "editable": True, "is_main": name == "bird.conf",
    }


@pytest.fixture
def bird(panel, browser, nodes, request):
    page = panel
    select_node(page, "杭州")
    if getattr(request, "param", "light") == "dark":
        button(page, "切换到夜间模式").click()
    tasks = PluginTasks(page, browser, nodes[0], "bird")
    original = "router id 192.0.2.1;"
    resource = bird_file("bird.conf", original)
    key = resource["resource_key"]
    task = tasks.claim("list", button(page, "打开插件").click)
    tasks.report(task, {"files": [resource, bird_file("local.conf", "# local")]})
    dialog = page.get_by_role("dialog", name="节点插件")
    tree = dialog.get_by_role("tree", name="BIRD 配置文件树")
    task = tasks.claim("read", tree.get_by_text("bird.conf", exact=True).click, resource_key=key)
    tasks.report(task, {**resource, "content": original})
    editor = dialog.get_by_label("配置内容")
    expect(editor).to_have_text(original)
    draft = "router id 192.0.2.2;"
    editor.press("Control+a")
    page.keyboard.insert_text(draft)
    save = button(dialog, "保存并刷新 (1)")
    expect(save).to_be_enabled()
    return tasks, dialog, editor, resource, draft


def test_bird_preserves_drafts_across_partial_refresh_and_inflight_save(panel, bird, axe_script):
    page = panel
    tasks, dialog, editor, resource, draft = bird
    key = resource["resource_key"]
    save = button(dialog, "保存并刷新 (1)")
    ports = dialog.get_by_role("tab", name=re.compile("端口台账"))
    syntax = dialog.get_by_role("combobox", name="语言模式")
    keyword = editor.get_by_text("router", exact=True)
    expect(keyword).to_be_visible()
    syntax.select_option("plain")
    expect(keyword).to_have_count(0)
    expect(editor).to_have_text(draft)
    syntax.select_option("bird")
    expect(keyword).to_be_visible()
    editor.press("Control+a")
    editor.press("Tab")
    expect(editor).to_have_text(re.compile(r"^\s+router"))
    editor.press("Shift+Tab")
    expect(editor).to_have_text(draft)
    editor.press("Control+f")
    expect(dialog.locator(".cm-search")).to_be_visible()
    page.keyboard.press("Escape")
    expect(dialog.locator(".cm-search")).to_have_count(0)
    audit(page, axe_script, "bird")
    with confirmation(page, "是否放弃"):
        ports.click()
    with confirmation(page, "是否放弃"):
        page.keyboard.press("Escape")
    expect(editor).to_have_text(draft)
    with confirmation(page, "刷新配置树", accept=True):
        task = tasks.claim("list", button(dialog, "刷新配置树").click)
    tasks.report(task, {"files": [], "partial": True})
    failure = page.get_by_role("dialog", name="插件执行失败")
    expect(failure).to_contain_text("已保留当前草稿")
    button(failure, "知道了").click()
    expect(editor).to_have_text(draft)
    with confirmation(page, "确认保存 1 个", accept=True):
        task = tasks.claim("apply_many", lambda: editor.press("Control+s"), reload=True, files=[
            {"resource_key": key, "base_sha256": resource["sha256"], "content": draft},
        ])
    expect(button(dialog, "保存中")).to_be_disabled()
    later = "router id 192.0.2.3;"
    editor.press("Control+a")
    page.keyboard.insert_text(later)
    expect(editor).to_have_text(later)
    version = bird_file("bird.conf", draft)
    tasks.report(task, {"applied": True, "files": [version]})
    expect(save).to_be_enabled()
    expect(editor).to_have_text(later)
    with confirmation(page, "确认保存 1 个", accept=True):
        task = tasks.claim("apply_many", save.click, reload=True, files=[
            {"resource_key": key, "base_sha256": version["sha256"], "content": later},
        ])
    tasks.report(task, {"applied": True, "files": [bird_file("bird.conf", later)]})
    expect(button(dialog, "保存并刷新")).to_be_disabled()
    ports.click()
    expect(dialog.get_by_label("搜索端口台账")).to_be_visible()
    expect(editor).to_have_count(0)


@pytest.mark.parametrize("bird", ["dark"], indirect=True)
def test_bird_validation_and_missing_versions_preserve_unconfirmed_file(panel, bird, axe_script):
    page = panel
    tasks, dialog, editor, main_config, first = bird
    page.set_viewport_size({"width": 375, "height": 812})
    local = bird_file("local.conf", "# local")
    key = local["resource_key"]
    task = tasks.claim("read", dialog.get_by_text("local.conf", exact=True).click, resource_key=key)
    tasks.report(task, {**local, "content": "# local"})
    expect(editor).to_have_text("# local")
    invalid = "define local_as = ;"
    editor.press("Control+a")
    page.keyboard.insert_text(invalid)
    save = button(dialog, "保存并刷新 (2)")
    expect(save).to_be_enabled()
    audit(page, axe_script, "bird-mobile-dark")
    validate = button(dialog, "校验")
    expect(validate).to_have_accessible_description(re.compile("校验只提交当前文件"))
    expect(save).to_have_accessible_description(re.compile("保存并刷新会提交所有已修改的文件"))
    task = tasks.claim("validate", validate.click, resource_key=key, content=invalid)
    expect(save).to_be_disabled()
    expect(editor).to_have_attribute("aria-readonly", "true")
    expect(editor).not_to_be_editable()
    tasks.report(task, {"valid": False, "resource_key": key, "check": {"returncode": 1, "stderr": "local.conf:1"}})
    failure = page.get_by_role("dialog", name="插件执行失败")
    expect(failure).to_contain_text("BIRD 配置校验未通过")
    expect(failure).to_contain_text("本次只提交了 local.conf")
    expect(failure).to_contain_text("local.conf:1")
    button(failure, "知道了").click()
    expect(editor).to_be_editable()
    expect(editor).to_have_text(invalid)
    second = "define local_as = 64512;"
    editor.press("Control+a")
    page.keyboard.insert_text(second)
    expect(editor).to_have_text(second)
    task = tasks.claim("validate", validate.click, resource_key=key, content=second)
    tasks.report(task, {"valid": True, "resource_key": key})
    expect(page.get_by_text("BIRD 配置校验通过。本次只提交了 local.conf，其他文件使用节点上的版本。")).to_be_visible()
    expect(save).to_be_enabled()
    dialog.get_by_text("bird.conf *", exact=True).click()
    expect(editor).to_have_text(first)
    pending = {"resource_key": key, "base_sha256": local["sha256"], "content": second}
    with confirmation(page, "确认保存 2 个", accept=True):
        task = tasks.claim("apply_many", save.click, reload=True, files=[
            {"resource_key": main_config["resource_key"], "base_sha256": main_config["sha256"], "content": first},
            pending,
        ])
    tasks.report(task, {"applied": True, "files": [bird_file("bird.conf", first)]})
    expect(failure).to_contain_text("已保留未确认的修改")
    button(failure, "知道了").click()
    dialog.get_by_text("local.conf *", exact=True).click()
    expect(editor).to_have_text(second)
    with confirmation(page, "确认保存 1 个", accept=True):
        task = tasks.claim("apply_many", button(dialog, "保存并刷新 (1)").click, reload=True, files=[pending])
    tasks.report(task, {"error": "BIRD resource changed on node"}, status="failed")
    expect(failure).to_contain_text("配置文件已被其他人修改")
    button(failure, "知道了").click()
    expect(editor).to_have_text(second)
    with confirmation(page, "是否放弃", accept=True):
        button(dialog, "关闭").click()
    expect(dialog).to_have_count(0)
