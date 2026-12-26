"""表单、密钥与历史导航的真实浏览器回归，复用临时主控、隔离数据库和网络范围。"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

from playwright.sync_api import expect

from browser_workflows import browser as browser, engine as engine, panel as panel
from link42_api import main, models


def button(root, title):
    return root.get_by_role("button", name=title, exact=True)


def write_to(path, method="POST"):
    return lambda response: response.url.endswith(path) and response.request.method == method


def test_settings_and_token_lifecycle(panel):
    page = panel
    page.set_viewport_size({"width": 375, "height": 812})
    opener = button(page, "设置")
    opener.click()
    dialog = page.get_by_role("dialog")
    name = dialog.locator("[name=site_title]")
    name.fill("尚未保存的站点标题")
    button(dialog, "API 令牌").click()
    token_name = dialog.locator("[name=lg_name]")
    token_name.fill("只读访问")
    nodes = dialog.get_by_label("读取节点列表与详情")
    bird = dialog.get_by_label("发起 BIRD、ping、traceroute 查询并读取结果")
    expect(nodes).to_be_checked()
    expect(bird).not_to_be_checked()
    nodes.uncheck()
    button(dialog, "生成令牌").click()
    expect(nodes).to_be_focused()
    nodes.check()
    field = dialog.locator("[name=lg_expires_at]")
    end = (datetime.now(timezone(timedelta(hours=8))) + timedelta(days=2)).replace(second=0, microsecond=0)
    field.fill(end.strftime("%Y-%m-%dT%H:%M"))
    path = "/api/integrations/looking-glass/tokens"
    with page.expect_response(write_to(path)) as response:
        button(dialog, "生成令牌").click()
    created = response.value.json()
    assert created["scopes"] == ["looking_glass.nodes.read"]
    assert datetime.fromisoformat(created["expires_at"]).replace(tzinfo=timezone.utc) == end
    path = f"{path}/{created['id']}"
    cleartext = dialog.locator(".tokenReveal .tokenBox")
    expect(cleartext).to_have_text(created["token"])
    assert created["token"] not in page.url
    assert created["token"] not in page.evaluate("JSON.stringify([localStorage,sessionStorage,history.state])")
    button(dialog, "站点与账号").click()
    expect(name).to_have_value("尚未保存的站点标题")
    button(dialog, "API 令牌").click()
    button(dialog, "隐藏令牌").click()
    assert created["token"] not in page.content()
    row = dialog.locator(".tokenListItem")
    button(row, "编辑").click()
    expect(field).to_have_value(end.strftime("%Y-%m-%dT%H:%M"))
    token_name.fill("路由查询")
    field.fill("")
    assert field.evaluate("field => field.checkValidity()")
    bird.check()
    nodes.uncheck()
    dialog.get_by_label("启用令牌", exact=True).uncheck()
    with page.expect_response(write_to(path, "PATCH")) as updated:
        button(dialog, "保存令牌设置").click()
    assert updated.value.request.headers["x-link42-if-revision"] == created["revision"]
    assert updated.value.request.post_data_json == {
        "name": "路由查询", "expires_at": None, "enabled": False, "scopes": ["looking_glass.bird.route"],
    }
    expect(row).to_contain_text("已停用")
    expect(row).to_contain_text("长期有效")
    button(row, "吊销").click()
    button(row, "确认吊销").click()
    expect(row).to_contain_text("已吊销")
    button(row, "轮换").click()
    button(row, "确认轮换").click()
    expect(row).to_contain_text("已启用")
    expect(cleartext).to_be_visible()
    assert cleartext.inner_text() != created["token"]
    button(row, "删除").click()
    button(row, "取消").click()
    expect(row).to_have_count(1)
    button(row, "删除").click()
    button(row, "确认删除").click()
    expect(row).to_have_count(0)
    expect(cleartext).to_have_count(0)
    page.keyboard.press("Escape")
    expect(opener).to_be_focused()


def test_node_address_validation_and_edit_draft(panel):
    page = panel
    opener = button(page, "编辑节点 杭州")
    opener.click()
    dialog = page.get_by_role("dialog")
    addresses = dialog.locator("[name=internal_ipv4s]")
    proxy = dialog.locator("[name=github_proxy_url]")
    save = button(dialog, "保存节点")
    addresses.fill("10.42.1.2,10.42.1.2/32")
    save.click()
    expect(addresses).to_have_attribute("aria-invalid", "true")
    expect(addresses).to_be_focused()
    addresses.fill("10.42.1.2,10.42.1.3/32")
    proxy.fill("https://user@mirror.example.org")
    save.click()
    expect(proxy).to_be_focused()
    proxy.fill("https://mirror.example.org/download/")
    dialog.locator("[name=endpoint_ip_draft]").fill("gate.example.org")
    button(dialog, "凭据与删除").click()
    button(dialog, "节点信息").click()
    expect(addresses).to_have_value("10.42.1.2,10.42.1.3/32")
    with page.expect_response(write_to("/api/nodes/1", "PATCH")) as saved:
        save.click()
    result = saved.value.json()
    assert result["internal_ipv4s"] == ["10.42.1.2/32", "10.42.1.3/32"]
    assert result["endpoint_ips"] == ["192.0.2.1", "gate.example.org"]
    assert result["github_proxy_url"] == "https://mirror.example.org/download/"
    expect(page.get_by_text("节点信息已保存。")).to_be_visible()
    expect(button(dialog, "关闭")).to_be_enabled()
    page.keyboard.press("Escape")
    expect(opener).to_be_focused()
    opener.click()
    expect(addresses).to_have_value("10.42.1.2/32, 10.42.1.3/32")


def test_deep_link_modal_navigation_and_reload(panel):
    page = panel
    origin = page.url.split("#")[0]
    page.goto(origin + "?open#nodes/2")
    expect(page.locator(".nodeTitle h2")).to_have_text("上海")
    button(page, "链路监测").click()
    expect(page).to_have_url(re.compile("#links$"))
    button(page, "设置").click()
    expect(page.get_by_role("dialog")).to_be_visible()
    page.go_back()
    expect(page.get_by_role("dialog")).to_have_count(0)
    expect(page).to_have_url(re.compile("#links$"))
    expect(button(page, "设置")).to_be_focused()
    page.go_back()
    expect(page.locator(".nodeTitle h2")).to_have_text("上海")
    page.go_forward()
    expect(page).to_have_url(re.compile("#links$"))
    page.goto(origin + "?open#nodes/1")
    expect(page.locator(".nodeTitle h2")).to_have_text("杭州")
    page.reload()
    expect(page).to_have_url(re.compile("#overview$"))
    expect(page.locator(".topologyFlowNode")).to_have_count(2)
    page.goto(origin + "?open#nodes/900")
    expect(page).to_have_url(re.compile("#overview$"))
    expect(page.get_by_text("所选节点已不在列表中。")).to_be_visible()


def fixture_interface(node_id=1, imported=False, multi=False):
    other = 3 - node_id
    interface = models.WireGuardInterface(
        id=3 if multi else node_id,
        node_id=node_id,
        name="multi-peer" if multi else f"wg-east-{node_id}",
        source="imported" if imported else "created",
        managed=not imported,
        tunnel_ips=[f"10.42.1.{node_id}/30"],
        dns=["10.42.1.53"],
        mtu=1400,
        listen_port=51000 + node_id,
        warnings=["检测到多个 Peer，仅读取第一个对端。"] if multi else [],
    )
    interface.peers.append(models.WireGuardPeer(
        source=interface.source, public_key="B" * 43 + "=", name=f"对端 {other}",
        endpoint_host="192.0.2.1" if other == 1 else "203.0.113.9",
        endpoint_port=61000 + other, allowed_ips=[f"10.42.1.{other}/32"], persistent_keepalive=0,
    ))
    return interface


def select_interface(page, number):
    page.locator(f'.connectionLine[data-config-id="{number}"] .connectionOpen').click()
    return page.locator(".modalPanel.configPanel")


def test_manual_save_preserves_later_draft_and_deletions_are_scoped(panel):
    page = panel
    with main.SessionLocal.begin() as db:
        db.add(fixture_interface())
    button(page, "刷新").click()
    dialog = select_interface(page, 1)
    path = "/api/wireguard/configs/1"
    key = dialog.locator("[name=private_key]")
    port = dialog.locator("[name=listen_port]")
    key.fill("A" * 43 + "=")
    port.fill("52001")
    expect(dialog.locator("[name=dns]")).to_have_value("10.42.1.53")

    def edit_while_saving(route):
        # 主控处理真实请求，在响应抵达页面前继续编辑。不得清除后输入的密钥或端口。
        saved = route.fetch()
        port.fill("53001")
        key.fill("C" * 43 + "=")
        route.fulfill(response=saved)

    page.route("**" + path, edit_while_saving, times=1)
    with page.expect_response(write_to(path, "PATCH")) as saved:
        button(dialog, "保存配置修改").click()
    assert saved.value.json()["listen_port"] == 52001
    expect(page.get_by_text("WireGuard 配置已保存。")).to_be_visible()
    expect(key).to_have_value("C" * 43 + "=")
    expect(port).to_have_value("53001")
    expect(dialog.locator(".editWarning")).to_contain_text("本端接口")
    remove = button(dialog, "移除对端")
    remove.click()
    overlay = page.locator(".modalPanel.compactModal")
    expect(overlay).to_contain_text("对端 2")
    page.keyboard.press("Escape")
    expect(remove).to_be_focused()
    remove.click()
    with page.expect_response(write_to(path + "/peer", "DELETE")):
        button(overlay, "确认移除对端").click()
    expect(dialog.get_by_text("尚未设置对端。", exact=False)).to_be_visible()
    expect(dialog.locator("[name=allowed_ips]")).to_have_value("")
    expect(port).to_have_value("53001")
    with main.SessionLocal() as db:
        interface = db.get(models.WireGuardInterface, 1)
        assert not interface.peers
        assert interface.listen_port == 52001
        assert interface.dns == ["10.42.1.53"]
    button(dialog, "删除配置").click()
    cleanup = overlay.get_by_role("checkbox")
    expect(cleanup).not_to_be_checked()
    cleanup.check()
    expect(button(overlay, "删除记录并清理节点")).to_be_enabled()
    button(overlay, "取消").click()
    button(dialog, "删除配置").click()
    expect(cleanup).not_to_be_checked()
    with page.expect_response(write_to(path, "DELETE")):
        button(overlay, "仅删除 Link42 记录").click()
    expect(page.locator(".modalPanel")).to_have_count(0)
    assert "C" * 43 not in page.content()
    with main.SessionLocal() as db:
        assert db.get(models.WireGuardInterface, 1) is None
        assert not db.query(models.AgentTask).filter_by(type="wireguard.delete_config").count()


def test_import_replacement_consent_and_nat_mapping(panel):
    page = panel
    with main.SessionLocal.begin() as db:
        db.add_all([fixture_interface(1, True), fixture_interface(2, True), fixture_interface(1, True, multi=True)])
    button(page, "刷新").click()
    dialog = select_interface(page, 3)
    expect(button(dialog, "接管导入配置")).to_be_disabled()
    expect(button(dialog, "导入为受管连接")).to_be_disabled()
    expect(button(dialog, "删除观察记录")).to_be_enabled()
    page.keyboard.press("Escape")
    dialog = select_interface(page, 1)
    button(dialog, "导入为受管连接").click()
    dialog.locator("[name=peer_node_id]").select_option(label="上海")
    remote = dialog.get_by_label("替换对端导入配置")
    remote.select_option(label="wg-east-2")
    expect(dialog.locator("[name=local_listen_port]")).to_have_value("51001")
    expect(dialog.locator("[name=peer_listen_port]")).to_have_value("51002")
    expect(dialog.locator("[name=local_endpoint_port]")).to_have_value("61001")
    expect(dialog.locator("[name=peer_endpoint_port]")).to_have_value("61002")
    expect(dialog.locator("[name=persistent_keepalive]")).to_have_value("0")
    authorize = dialog.locator("[name=replace_confirmed]")
    mismatch = dialog.locator("[name=force_endpoint_mismatch]")
    expect(authorize).not_to_be_checked()
    expect(mismatch).not_to_be_checked()
    expect(dialog).to_contain_text("旧接口设置了 DNS")
    authorize.check()
    mismatch.check()
    remote.select_option(value="")
    remote.select_option(label="wg-east-2")
    expect(authorize).not_to_be_checked()
    expect(mismatch).not_to_be_checked()
    authorize.check()
    button(dialog, "确认替换并启动双方连接").click()
    expect(mismatch).to_be_focused()
    mismatch.check()
    with page.expect_response(write_to("/api/nodes/1/wireguard/managed-links")) as created:
        button(dialog, "确认替换并启动双方连接").click()
    assert created.value.ok
    values = created.value.request.post_data_json
    assert values["force_endpoint_mismatch"] is True
    assert values["replace_local_interface_id"] == 1 and values["replace_peer_interface_id"] == 2
    assert values["local_endpoint_port"] == 61001 and values["peer_endpoint_port"] == 61002
    expect(dialog.locator("[name=local_interface_name]")).to_have_value("wg-east-1")
    expect(button(dialog, "保存并下发双方配置")).to_be_visible()


def test_expired_token_requires_valid_expiration_before_rotation(panel):
    page = panel
    path = "/api/integrations/looking-glass/tokens"
    result = page.request.post(
        page.url.split("#")[0].rstrip("/") + path,
        headers={"X-Link42-CSRF": "1"},
        data={"name": "旧版凭据", "scopes": ["looking_glass.nodes.read"], "expires_at": "2001-01-01T00:01:23Z"},
    )
    assert result.ok
    original = result.json()
    button(page, "设置").click()
    dialog = page.get_by_role("dialog")
    button(dialog, "API 令牌").click()
    row = dialog.locator(".tokenListItem")
    expect(row).to_contain_text("已过期")
    expect(button(row, "轮换")).to_be_disabled()
    button(row, "编辑").click()
    expect(dialog.locator("[name=lg_expires_at]")).to_have_value("2001-01-01T08:01")
    dialog.locator("[name=lg_name]").fill("临时停用")
    dialog.get_by_label("启用令牌", exact=True).uncheck()
    with page.expect_response(write_to(f"{path}/{original['id']}", "PATCH")) as updated:
        button(dialog, "保存令牌设置").click()
    assert updated.value.request.post_data_json == {"name": "临时停用", "enabled": False}
    expect(button(row, "轮换")).to_be_disabled()
    button(row, "编辑").click()
    dialog.locator("[name=lg_expires_at]").fill("")
    with page.expect_response(write_to(f"{path}/{original['id']}", "PATCH")) as cleared:
        button(dialog, "保存令牌设置").click()
    assert cleared.value.request.post_data_json == {"expires_at": None}
    expect(row).to_contain_text("已停用")
    expect(button(row, "轮换")).to_be_enabled()
    assert original["token"] not in page.content()


def test_monitor_partial_update_while_another_admin_edits(panel):
    page = panel
    with main.SessionLocal.begin() as db:
        db.add(fixture_interface())
    button(page, "刷新").click()
    page.locator(".connectionMonitor").first.click()
    dialog = page.get_by_role("dialog")
    dialog.locator("[name=name]").fill("跨区专线")
    dialog.locator("[name=retention_days]").fill("91")
    save = button(dialog, "保存监测")
    save.click()
    retention = dialog.locator("[name=retention_days]")
    expect(retention).to_be_focused()
    expect(dialog.locator(".fieldError:visible")).to_have_text("保留时间不能大于 90")
    assert retention.evaluate("el => document.getElementById(el.getAttribute('aria-errormessage')).textContent") == "保留时间不能大于 90"
    retention.fill("17")
    expect(dialog.locator(".fieldError:visible")).to_have_count(0)
    with page.expect_response(write_to("/api/wireguard/configs/1/link-monitor")) as response:
        save.click()
    record = response.value.json()
    path = f"/api/link-monitors/{record['id']}"
    toggle = dialog.locator(".monitorSettingsToggle")
    toggle.click()
    interval = dialog.locator("[name=interval_seconds]")
    interval.fill("19")
    # 第二个 HTTP 客户端修改保留期，切换时间范围后仍应只提交操作员改过的间隔。
    changed = page.request.patch(
        page.url.split("#")[0].rstrip("/") + path,
        headers={"X-Link42-CSRF": "1"}, data={"retention_days": 23},
    )
    assert changed.ok
    with page.expect_response(lambda response: "window=6h" in response.url):
        button(dialog, "6 小时").click()
    expect(toggle).to_contain_text("保留 23 天")
    expect(interval).to_have_value("19")
    with page.expect_response(write_to(path, "PATCH")) as saved:
        save.click()
    assert saved.value.request.post_data_json == {"interval_seconds": 19}
    assert saved.value.json()["retention_days"] == 23
    expect(toggle).to_contain_text("每 19 秒")
    toggle.click()
    expect(dialog.locator("[name=retention_days]")).to_have_value("23")
    button(dialog, "删除监测").click()
    button(dialog, "取消").click()
    expect(dialog.locator("[name=name]")).to_have_value("跨区专线")
    button(dialog, "删除监测").click()
    with page.expect_response(write_to(path, "DELETE")):
        button(dialog, "确认删除").click()
    expect(toggle).to_have_count(0)
    expect(dialog.locator("[name=name]")).to_have_value("")


def test_install_command_and_rotated_credential_stay_separate(panel):
    page = panel
    button(page, "设置").click()
    dialog = page.get_by_role("dialog")
    dialog.locator("[name=controller_url]").fill("https://link42.example.org")
    button(dialog, "保存设置").click()
    button(page.locator(".nodeDirectory"), "添加节点").click()
    dialog.locator("[name=name]").fill("深圳")
    dialog.locator("[name=endpoint_ip_draft]").fill("192.0.2.3")
    button(dialog, "创建节点").click()
    credentials = dialog.locator(".agentCredentials")
    token = credentials.locator(".tokenBox").first
    command = credentials.locator(".tokenBox").last
    expect(button(credentials, "复制令牌")).to_be_visible()
    original = token.inner_text()
    assert original
    for system in ["linux", "openwrt"]:
        credentials.get_by_label("节点系统").select_option(system)
        rendered = command.inner_text()
        assert original not in rendered
        assert "LINK42_AGENT_TOKEN=" not in rendered
        assert "LINK42_AGENT_TOKEN_PROMPT=1" in rendered
        assert "LINK42_NODE_ID='3'" in rendered
        assert ("sudo env" in rendered) == (system == "linux")
        if page.context.browser.browser_type.name == "chromium":
            page.context.grant_permissions(["clipboard-read", "clipboard-write"])
            button(credentials, "复制安装命令").click()
            expect(page.get_by_text("安装命令已复制。")).to_be_visible()
            assert page.evaluate("navigator.clipboard.readText()") == rendered
    credentials.locator("summary").click()
    expect(credentials).to_contain_text("LINK42_AGENT_TOKEN_FILE=/private/path")
    expect(credentials).to_contain_text("0600")
    assert original not in page.evaluate("JSON.stringify([localStorage,sessionStorage,history.state])")
    button(dialog, "完成").click()
    button(page, "编辑节点 深圳").click()
    button(dialog, "凭据与删除").click()
    button(dialog, "轮换令牌").click()
    button(dialog, "确认轮换").click()
    replacement = token.inner_text()
    assert replacement and replacement != original
    assert replacement not in command.inner_text()
    expect(command).to_contain_text("LINK42_AGENT_TOKEN_PROMPT=1")
    page.keyboard.press("Escape")
    expect(dialog).to_have_count(0)
    assert original not in page.content() and replacement not in page.content()
