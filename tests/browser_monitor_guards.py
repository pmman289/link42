"""两位管理员共享临时主控，验证轮询与写入交错时的监测归属。"""

import pytest
from playwright.sync_api import expect

from browser_async_ui import hold
from browser_web_forms import button, fixture_interface, write_to
from browser_workflows import browser as browser, engine as engine, panel as panel
from link42_api import main
from visual_workflows import check_layout

BOUND = "/api/wireguard/configs/1/link-monitor"
ITEM = "/api/link-monitors/1"
PAYLOAD = {"name": "跨区专线", "target_host": "10.42.1.2"}
VERSION = "x-link42-revision"
GUARD = "x-link42-if-revision"


def other_admin(page, method, path, data=None):
    origin = page.url.split("#")[0].rstrip("/")
    response = page.request.fetch(origin + path, method=method, headers={"X-Link42-CSRF": "1"}, data=data)
    assert response.ok
    return response


def open_monitor(page, *, configured=True):
    with main.SessionLocal.begin() as db:
        db.add(fixture_interface())
    if configured:
        other_admin(page, "POST", BOUND, PAYLOAD)
    button(page, "刷新").click()
    with page.expect_response(write_to(BOUND, "GET")) as response:
        page.locator(".connectionMonitor").first.click()
    dialog = page.get_by_role("dialog", name="链路监测")
    if configured:
        dialog.locator(".monitorSettingsToggle").click()
    expect(button(dialog, "保存监测")).to_be_enabled()
    return dialog, response.value.headers[VERSION]


def test_delete_confirmation_dies_when_a_monitor_disappears_and_is_recreated(panel):
    page = panel
    page.set_viewport_size({"width": 375, "height": 812})
    dialog, previous = open_monitor(page)
    interval = dialog.locator("[name=interval_seconds]")
    interval.fill("24")
    button(dialog, "删除监测").click()
    expect(button(dialog, "确认删除")).to_be_visible()
    other_admin(page, "DELETE", ITEM)
    button(dialog, "6 小时").click()
    expect(dialog.locator(".monitorSettingsToggle")).to_have_count(0)
    expect(button(dialog, "确认删除")).to_have_count(0)
    expect(button(dialog, "保存监测")).to_be_disabled()
    replacement = other_admin(page, "POST", BOUND, PAYLOAD)
    assert replacement.json()["id"] == 1 and replacement.headers[VERSION] != previous
    expect(dialog.locator(".monitorSettingsToggle")).to_be_visible(timeout=12000)
    expect(button(dialog, "确认删除")).to_have_count(0)
    expect(button(dialog, "删除监测")).to_be_disabled()
    expect(button(dialog, "保存监测")).to_be_disabled()
    expect(interval).to_have_value("24")
    expect(dialog.get_by_role("alert")).to_contain_text("原草稿")
    assert dialog.evaluate("el => el.scrollWidth <= el.clientWidth")
    button(dialog, "载入当前设置").click()
    expect(interval).to_have_value("10")
    button(dialog, "删除监测").click()
    with page.expect_response(write_to(ITEM, "DELETE")) as deleted:
        button(dialog, "确认删除").click()
    assert deleted.value.request.headers[GUARD] == replacement.headers[VERSION]
    expect(dialog.locator("[name=name]")).to_have_value("")


def test_creation_draft_and_same_field_conflicts_never_overwrite_other_admin(panel):
    page = panel
    dialog, _ = open_monitor(page, configured=False)
    name = dialog.locator("[name=name]")
    name.fill("原创建草稿")
    other_admin(page, "POST", BOUND, PAYLOAD)
    expect(dialog.get_by_role("alert")).to_contain_text("原草稿", timeout=12000)
    expect(name).to_have_value("原创建草稿")
    expect(button(dialog, "保存监测")).to_be_disabled()
    button(dialog, "载入当前设置").click()
    expect(name).to_have_value(PAYLOAD["name"])
    name.fill("我的修改")
    changed = other_admin(page, "PATCH", ITEM, {"name": "其他人已改名"})
    button(dialog, "6 小时").click()
    expect(dialog.locator(".modalHeader")).to_contain_text("其他人已改名")
    button(dialog, "保存监测").click()
    expect(page.get_by_text("你修改的字段已被其他人更新。", exact=False)).to_be_visible()
    expect(name).to_have_value("我的修改")
    assert other_admin(page, "GET", BOUND).json()["name"] == "其他人已改名"
    button(dialog, "载入当前设置").click()
    expect(name).to_have_value("其他人已改名")
    name.fill("核对后改名")
    with page.expect_response(write_to(ITEM, "PATCH")) as saved:
        button(dialog, "保存监测").click()
    assert saved.value.request.headers[GUARD] == changed.headers[VERSION]
    assert saved.value.json()["name"] == "核对后改名"


@pytest.mark.parametrize("mismatch", ["node", "endpoint", "version", "missing"])
def test_poll_rejects_mismatched_or_unversioned_data(panel, mismatch):
    page = panel
    dialog, previous = open_monitor(page)
    button(dialog, "删除监测").click()

    def interfere(route):
        response = route.fetch()
        body, headers = response.json(), response.headers.copy()
        if mismatch == "missing":
            del headers[VERSION]
        else:
            assert route.request.headers[GUARD] == previous
            if mismatch == "node":
                body["monitor"]["node_id"] = 2
            elif mismatch == "endpoint":
                body["monitor"].update(interface_id=None, connection_endpoint_id=1)
            else:
                headers[VERSION] = "replaced"
        route.fulfill(response=response, json=body, headers=headers)

    path = BOUND if mismatch == "missing" else ITEM + "/samples?window=6h"
    page.route("**" + path, interfere, times=1)
    button(dialog, "6 小时").click()
    expect(dialog.get_by_role("alert")).to_contain_text("当前数据可能已过期")
    expect(button(dialog, "确认删除")).to_have_count(0)
    expect(button(dialog, "保存监测")).to_be_disabled()
    expect(button(dialog, "删除监测")).to_be_disabled()
    button(dialog, "重试").click()
    expect(button(dialog, "保存监测")).to_be_enabled()
    expect(button(dialog, "确认删除")).to_have_count(0)


@pytest.mark.parametrize(("method", "interrupted"), [
    pytest.param("POST", False, marks=pytest.mark.expects_http_error("POST", BOUND, 412)),
    pytest.param("PATCH", False, marks=pytest.mark.expects_http_error("PATCH", ITEM, 412)),
    pytest.param("DELETE", False, marks=pytest.mark.expects_http_error("DELETE", ITEM, 412)),
    ("DELETE", True),
])
def test_in_flight_write_cannot_apply_to_a_new_monitor(panel, method, interrupted):
    page = panel
    dialog, version = open_monitor(page, configured=method != "POST")
    if method == "DELETE":
        button(dialog, "删除监测").click()
        action = button(dialog, "确认删除")
    else:
        dialog.locator("[name=target_host]").fill("10.42.1.9")
        action = button(dialog, "保存监测")
    route = hold(page, BOUND if method == "POST" else ITEM, method, action.click)
    assert route.request.headers[GUARD] == version
    if method != "POST":
        other_admin(page, "DELETE", ITEM)
    current = other_admin(page, "POST", BOUND, PAYLOAD)
    rejected = route.fetch()
    assert rejected.status == 412 and rejected.json() == {"detail": "resource revision changed"}
    if interrupted:
        # 主控拒绝后响应丢失，浏览器不知道结果也必须重新读取，不能重放删除。
        route.abort()
    else:
        route.fulfill(response=rejected)
        expect(page.get_by_text("其他操作已更改或替换了这份配置", exact=False)).to_be_visible()
    expect(dialog.get_by_role("alert")).to_contain_text("原草稿")
    expect(button(dialog, "确认删除")).to_have_count(0)
    expect(button(dialog, "保存监测")).to_be_disabled()
    assert other_admin(page, "GET", BOUND).headers[VERSION] == current.headers[VERSION]


def test_an_empty_draft_cannot_reactivate_after_a_short_lived_monitor(panel):
    page = panel
    dialog, original = open_monitor(page, configured=False)
    name = dialog.locator("[name=name]")
    name.fill("不能重放")
    other_admin(page, "POST", BOUND, PAYLOAD)
    expect(dialog.locator(".monitorSettingsToggle")).to_be_visible(timeout=12000)
    expect(button(dialog, "保存监测")).to_be_disabled()
    other_admin(page, "DELETE", ITEM)
    button(dialog, "6 小时").click()
    expect(dialog.locator(".monitorSettingsToggle")).to_have_count(0)
    assert other_admin(page, "GET", BOUND).headers[VERSION] == original
    expect(name).to_have_value("不能重放")
    expect(button(dialog, "保存监测")).to_be_disabled()
    button(dialog, "载入当前设置").click()
    expect(name).to_have_value("")
    expect(button(dialog, "保存监测")).to_be_enabled()


@pytest.mark.parametrize("protocol", ["wireguard", "gre"])
def test_peer_link_local_monitor_defaults_follow_the_direction_and_preserve_edits(panel, protocol):
    page = panel
    link = {
        "peer_node_id": 2, "local_interface_name": "e1", "peer_interface_name": "w1",
        "local_tunnel_ips": ["10.42.0.1/30", "fe80::1/64"],
        "peer_tunnel_ips": ["10.42.0.2/30", "fe80::2/64"],
    }
    if protocol == "wireguard":
        other_admin(page, "POST", "/api/nodes/1/wireguard/managed-links", {
            **link, "local_listen_port": 51001, "peer_listen_port": 51002,
            "local_endpoint_host": "192.0.2.1", "peer_endpoint_host": "192.0.2.2",
        })
        expected = "fe80::2%e1"
    else:
        with main.SessionLocal.begin() as db:
            db.get(main.models.Node, 1).agent_platform = {"service_manager": "openwrt-uci"}
        other_admin(page, "POST", "/api/nodes/1/connections/managed", {
            **link, "local_outer_ip": "192.0.2.1", "peer_outer_ip": "192.0.2.2", "risk_accepted": True,
        })
        expected = "fe80::2%gre4-e1"

    page.reload()
    button(page, "杭州 192.0.2.1 在线").click()
    if protocol == "gre":
        page.set_viewport_size({"width": 375, "height": 812})
    page.locator(".connectionMonitor").click()
    dialog = page.get_by_role("dialog", name="链路监测")
    target = dialog.locator("[name=target_host]")
    expect(target).to_have_value(expected)
    check_layout(page, f"monitor-{protocol}", **page.viewport_size)
    page.keyboard.press("Escape")
    page.reload()
    button(page, "链路监测").click()
    page.get_by_role("button", name="杭州 到 上海 的监测").click()
    expect(target).to_have_value(expected)
    with page.expect_response(lambda r: r.url.endswith("/link-monitor") and r.request.method == "POST") as saved:
        button(dialog, "保存监测").click()
    assert saved.value.json()["target_host"] == expected
    expect(dialog.locator(".modalHeader")).to_contain_text(expected)
    page.keyboard.press("Escape")
    reverse = page.get_by_role("button", name="上海 到 杭州 的监测")
    reverse.click()
    expect(target).to_have_value("fe80::1%w1")
    target.fill("10.42.0.1")
    button(dialog, "保存监测").click()
    expect(dialog.locator(".modalHeader")).to_contain_text("10.42.0.1")
    page.keyboard.press("Escape")
    reverse.click()
    dialog.locator(".monitorSettingsToggle").click()
    expect(target).to_have_value("10.42.0.1")
