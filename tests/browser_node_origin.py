"""通过回环主控验证节点地址、凭据命令和升级预览，不执行安装命令。"""

import pytest
from playwright.sync_api import expect

from browser_web_forms import button, write_to
from browser_workflows import browser as browser, engine as engine, panel as panel
from control_fixtures import prepare_upgrade_release
from link42_api import main

NODE = "/api/nodes/1"
PLAN = NODE + "/agent/upgrade-plan"
DEFAULT = "http://controller.test"
EDGE = "https://[2001:db8::5]:8443"
REPLACEMENT = "https://edge.example.org:9443"


@pytest.mark.parametrize("panel", ["empty"], indirect=True)
def test_registered_origin_survives_rotation_and_invalidates_a_late_upgrade_preview(panel, tmp_path, monkeypatch):
    page = panel
    page.set_viewport_size({"width": 375, "height": 812})
    button(page, "设置").click()
    dialog = page.get_by_role("dialog")
    dialog.locator("[name=controller_url]").fill(DEFAULT)
    button(dialog, "保存设置").click()
    page.locator(".welcomePanel button").click()
    dialog.locator("[name=name]").fill("广州")
    dialog.locator("[name=controller_url]").fill(EDGE + "/")
    dialog.locator("[name=endpoint_ip_draft]").fill("192.0.2.5")
    with page.expect_response(write_to("/api/nodes")) as created:
        button(dialog, "创建节点").click()
    assert created.value.json()["node"]["agent_controller_url"] == EDGE
    credentials = dialog.locator(".agentCredentials")
    command = credentials.locator(".tokenBox").last
    expect(command).to_contain_text(EDGE + "/sh/link42-agent.sh")
    button(dialog, "完成").click()

    with main.SessionLocal.begin() as session:
        prepare_upgrade_release(session, tmp_path, monkeypatch)

    button(page, "节点列表").click()
    button(page, "编辑节点 广州").click()
    address = dialog.locator("[name=agent_controller_url]")
    expect(address).to_have_value(EDGE)
    button(dialog, "凭据与删除").click()
    button(dialog, "轮换令牌").click()
    button(dialog, "确认轮换").click()
    expect(command).to_contain_text(EDGE)
    expect(command).not_to_contain_text(DEFAULT)
    expect(command).not_to_contain_text("LINK42_AGENT_TOKEN=")
    button(dialog, "Agent 管理").click()
    upgrade = dialog.locator("#node-agent .tokenBox")
    expect(upgrade).to_contain_text(EDGE)

    # 暂扣真实的升级预览，待新地址保存并重新预览后，再交付旧响应。
    pending = []
    page.route("**" + PLAN, lambda route: pending.append(route), times=1)
    with page.expect_request(lambda request: request.url.endswith(PLAN)):
        button(dialog, "刷新升级计划").click()
    expect(button(dialog, "刷新升级计划")).to_be_disabled()
    delayed, = pending
    old = delayed.fetch()
    assert old.ok and EDGE in old.json()["manual_command"]
    button(dialog, "节点信息").click()
    address.fill(REPLACEMENT + "/invalid")
    button(dialog, "保存节点").click()
    expect(address).to_be_focused()
    expect(address).to_have_attribute("aria-invalid", "true")
    address.fill(REPLACEMENT + "/")
    with page.expect_response(write_to(NODE, "PATCH")) as saved:
        button(dialog, "保存节点").click()
    assert saved.value.json()["agent_controller_url"] == REPLACEMENT
    expect(address).to_have_value(REPLACEMENT)
    button(dialog, "Agent 管理").click()
    expect(upgrade).to_contain_text(REPLACEMENT)
    with page.expect_response(write_to(PLAN, "GET")):
        delayed.fulfill(response=old)
    button(dialog, "凭据与删除").click()
    expect(command).to_contain_text(REPLACEMENT)
    button(dialog, "Agent 管理").click()
    expect(upgrade).to_contain_text(REPLACEMENT)
    expect(upgrade).not_to_contain_text(EDGE)

    button(dialog, "节点信息").click()
    address.clear()
    with page.expect_response(write_to(NODE, "PATCH")) as reset:
        button(dialog, "保存节点").click()
    assert reset.value.request.post_data_json["agent_controller_url"] is None
    assert reset.value.json()["agent_controller_url"] is None
    expect(address).to_have_attribute("placeholder", DEFAULT)
    button(dialog, "Agent 管理").click()
    expect(upgrade).to_contain_text(DEFAULT)
    button(dialog, "凭据与删除").click()
    expect(command).to_contain_text(DEFAULT)
    button(dialog, "关闭").click()
    expect(page.locator(".agentCredentials")).to_have_count(0)


def test_legacy_node_without_a_saved_default_can_set_its_address_after_rotation(panel):
    page = panel
    button(page, "编辑节点").click()
    dialog = page.get_by_role("dialog")
    address = dialog.locator("[name=agent_controller_url]")
    expect(address).to_have_value("")
    expect(address).to_have_attribute("placeholder", "当前没有可用的系统地址")
    button(dialog, "凭据与删除").click()
    button(dialog, "轮换令牌").click()
    expect(dialog.get_by_role("group", name="确认轮换令牌")).to_contain_text("只能查看令牌")
    button(dialog, "确认轮换").click()
    credentials = dialog.locator(".agentCredentials")
    expect(button(credentials, "复制令牌")).to_be_visible()
    expect(button(credentials, "复制安装命令")).to_have_count(0)
    token = credentials.locator(".tokenBox").first.inner_text()
    assert token
    button(dialog, "节点信息").click()
    address.fill(REPLACEMENT)
    with page.expect_response(write_to(NODE, "PATCH")):
        button(dialog, "保存节点").click()
    button(dialog, "凭据与删除").click()
    expect(button(credentials, "复制安装命令")).to_be_visible()
    assert credentials.locator(".tokenBox").first.inner_text() == token
    expect(credentials.locator(".tokenBox").last).to_contain_text(REPLACEMENT)


def test_rotation_uses_the_system_address_at_issue_time_instead_of_the_login_snapshot(panel):
    page = panel
    button(page, "设置").click()
    dialog = page.get_by_role("dialog")
    dialog.locator("[name=controller_url]").fill(DEFAULT)
    button(dialog, "保存设置").click()
    button(page, "编辑节点").click()
    expect(dialog.locator("[name=agent_controller_url]")).to_have_attribute("placeholder", DEFAULT)
    # 通过另一个 HTTP 客户端修改实际地址，不刷新本页缓存。
    settings = page.request.patch(
        page.url.split("#")[0].rstrip("/") + "/api/settings",
        headers={"X-Link42-CSRF": "1"},
        data={"username": "operator", "controller_url": REPLACEMENT},
    )
    assert settings.ok
    button(dialog, "凭据与删除").click()
    button(dialog, "轮换令牌").click()
    with page.expect_response(write_to(NODE + "/rotate-agent-token")) as result:
        button(dialog, "确认轮换").click()
    assert result.value.json()["effective_controller_url"] == REPLACEMENT
    command = dialog.locator(".agentCredentials .tokenBox").last
    expect(command).to_contain_text(REPLACEMENT)
    expect(command).not_to_contain_text(DEFAULT)
    button(dialog, "节点信息").click()
    expect(dialog.locator("[name=agent_controller_url]")).to_have_attribute("placeholder", REPLACEMENT)
    dialog.locator("[name=region]").fill("南区")
    with page.expect_response(write_to(NODE, "PATCH")):
        button(dialog, "保存节点").click()
    button(dialog, "凭据与删除").click()
    expect(command).to_contain_text(REPLACEMENT)
