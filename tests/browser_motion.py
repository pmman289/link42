"""控制台动效、低动态偏好与密集拓扑回归。只使用浏览器夹具的临时网络。"""

import pytest
from playwright.sync_api import expect

from browser_workflows import browser as browser, engine as engine, panel as panel
from link42_api import main
from network_records import sample_links, sample_nodes
from visual_workflows import check_layout, network as network


@pytest.mark.parametrize("panel", ["empty"], indirect=True)
def test_animated_routes_focus_and_pause(network):
    page = network
    page.set_viewport_size({"width": 1440, "height": 920})
    page.emulate_media(reduced_motion="no-preference")
    heads = page.locator(".signalHead")
    expect(heads).to_have_count(0)
    hub = page.locator(".topologyFlowNode", has_text="杭州")
    hub.click()
    expect(heads).to_have_count(4)
    expect(heads.first).to_be_visible()
    # 从选中的节点沿相邻链路只扩散一次，检查途中位置和结束状态。
    positions = heads.first.evaluate("""async head => {
        const animation = head.getAnimations()[0]
        await animation.ready
        const { iterations, duration } = animation.effect.getTiming()
        animation.pause()
        const positions = [.2, .5, .8].map(t => {
            animation.currentTime = t * duration
            return parseFloat(getComputedStyle(head).strokeDashoffset)
        })
        animation.finish()
        return [iterations, ...positions]
    }""")
    assert positions == pytest.approx([1, -20, -50, -80], abs=.1)
    expect(page.locator(".edgeSignal").first).to_have_css("opacity", "0")
    page.get_by_role("button", name="暂停动效").click()
    expect(heads.first).to_be_hidden()
    assert page.evaluate("document.getAnimations().length") == 0
    page.reload()
    expect(page.get_by_role("button", name="开启动效")).to_be_visible()
    hub.click()
    expect(heads.first).to_be_hidden()
    page.get_by_role("button", name="开启动效").click()
    expect(heads.first).to_be_visible()
    page.keyboard.press("Escape")
    expect(heads).to_have_count(0)
    label = page.locator(".topologyEdgeLabel").first.element_handle()
    page.locator(".topologyFlowNode", has_text="上海").hover()
    assert label.evaluate("el => el.isConnected")
    expect(page.locator(".topologyNode.related")).to_have_count(2)
    expect(page.locator(".topologyEdgeLabel.related")).to_have_count(1)
    expect(heads).to_have_count(1)
    expect(page.locator(".mapHelp")).to_contain_text("上海")
    check_layout(page, "trace", 1440, 920)
    page.get_by_role("button", name="收起节点列表").click()
    expect(page.locator(".nodeDirectory")).to_be_hidden()
    expect(page.locator(".topologyNode.related")).to_have_count(0)
    page.get_by_role("button", name="展开节点列表").click()
    expect(page.locator(".nodeDirectory")).to_be_visible()
    page.get_by_role("button", name="收起节点列表").click()
    page.keyboard.press("/")
    search = page.get_by_role("searchbox", name="搜索节点")
    expect(search).to_be_focused()
    expect(search).to_have_value("")
    page.emulate_media(reduced_motion="reduce")
    expect(heads.first).to_be_hidden()
    expect(page.locator(".motionButton")).to_have_count(0)
    assert page.evaluate("document.getAnimations().length") == 0


@pytest.mark.parametrize("panel", ["empty"], indirect=True)
def test_dense_hub_map(panel):
    page = panel
    page.emulate_media(reduced_motion="reduce")
    page.locator(".welcomePanel").wait_for()
    with main.SessionLocal.begin() as db:
        nodes = sample_nodes(db, 19)
        sample_links(db, nodes)
    page.reload()
    expect(page.locator(".topologyFlowNode")).to_have_count(19)
    for size in [(1440, 920), (390, 844), (1366, 840)]:
        check_layout(page, "hub", *size)
        assert page.evaluate("""() => {
            const rect = document.querySelector('.topologyCanvas').getBoundingClientRect()
            const items = Array.from(document.querySelectorAll('.topologyFlowNode,.topologyEdgeLabel'),
                el => el.getBoundingClientRect())
            return items.every((a, i) => a.top >= rect.top && a.left >= rect.left
                && a.right <= rect.right && a.bottom <= rect.bottom &&
                items.slice(i + 1).every(b => a.right <= b.left || b.right <= a.left
                    || a.top >= b.bottom || b.top >= a.bottom))
        }"""), size
    page.get_by_role("button", name="全屏", exact=True).click()
    expect(page.get_by_role("dialog").locator(".topologyFlowNode")).to_have_count(19)
    check_layout(page, "hub-fullscreen", 1366, 840)
    page.keyboard.press("Escape")
    expect(page.get_by_role("dialog")).to_have_count(0)


@pytest.mark.parametrize("panel", ["empty"], indirect=True)
def test_globe_animation_and_static_fallback(panel):
    page = panel
    page.set_viewport_size({"width": 1024, "height": 768})
    page.emulate_media(reduced_motion="no-preference")
    page.get_by_role("button", name="operator 的账户菜单").click()
    page.get_by_role("button", name="退出登录").click()
    layer = page.locator(".networkGlobe canvas:last-child")
    expect(layer).to_be_visible()
    # 首次测量时由 ResizeObserver 写入尺寸。等待属性出现，避免 WebKit 在严格 CSP 下执行字符串。
    width = page.locator(".networkGlobe canvas:first-child[width]").get_attribute("width")
    assert int(width or 0) > 300

    def changes():
        return layer.evaluate("""async canvas => {
            const ctx = canvas.getContext('2d')
            const read = () => ctx.getImageData(
                canvas.width / 2 - 70, canvas.height / 2 - 70, 140, 140
            ).data
            const first = read()
            if (!first.some(n => n > 0)) throw Error('empty map')
            for (let i = 0; i < 8; i++) await new Promise(requestAnimationFrame)
            return read().some((n, i) => first[i] !== n)
        }""")

    assert changes()
    page.get_by_role("button", name="暂停动效").click()
    expect(page.get_by_role("button", name="开启动效")).to_be_visible()
    assert not changes()
    page.get_by_role("button", name="开启动效").click()
    assert changes()
    page.emulate_media(reduced_motion="reduce")
    expect(page.locator(".motionButton")).to_have_count(0)
    assert not changes()


@pytest.mark.parametrize("panel", ["empty"], indirect=True)
def test_mixed_route_states_and_keyboard_navigation(panel):
    page = panel
    page.locator(".welcomePanel").wait_for()
    # 在隔离库内构造一条不可达、一条暂停、一条波动、一条无样本与一条正常链路。
    with main.SessionLocal.begin() as db:
        nodes = sample_nodes(db, 5)
        sample_links(db, nodes, samples=15)
        probe = main.models.LinkMonitorSample
        for item in db.query(probe).filter(probe.monitor_id.in_([1, 2])):
            item.success, item.latency_ms = False, None
        for identifier in (3, 4):
            db.get(main.models.LinkMonitor, identifier).enabled = False
        db.query(probe).filter(probe.monitor_id.in_([7, 8])).delete()
    page.reload()
    expect(page.locator(".topologyFlowNode")).to_have_count(5)
    for tone in ("healthy", "warning", "critical", "inactive", "unknown"):
        edge = page.locator(".react-flow__edge." + tone)
        expect(edge).to_have_count(1)
        expect(edge.locator(".signalHead")).to_have_count(0)
    # 广州同时连接波动线路（杭州）和正常线路（深圳）。
    page.locator(".topologyFlowNode", has_text="广州").click()
    for tone in ("healthy", "warning", "critical", "inactive", "unknown"):
        edge = page.locator(".react-flow__edge." + tone)
        expect(edge.locator(".signalHead")).to_have_count(int(tone in ("healthy", "warning")))
    page.keyboard.press("Escape")
    expect(page.locator(".edgeBreak").first).to_be_visible()
    for tone, status in {
        "healthy": "正常，延迟", "warning": "波动，延迟", "critical": "不可达，无延迟读数，丢包率 100.0%",
        "inactive": "已暂停", "unknown": "暂无数据",
    }.items():
        assert status in page.locator(".react-flow__edge." + tone).get_attribute("aria-label")
    check_layout(page, "route-states", 1440, 920)
    # 指针仍在另一个节点上时，按键移入画布也应更新相邻线路和底部提示。
    page.locator(".topologyFlowNode", has_text="南京").hover()
    expect(page.locator(".mapHelp")).to_contain_text("南京")
    page.keyboard.press("Tab")
    shanghai = page.locator(".topologyFlowNode", has_text="上海")
    shanghai.focus()
    expect(page.locator(".mapHelp")).to_contain_text("上海")
    expect(page.locator(".topologyNode.related")).to_have_count(2)
    shanghai.press("Enter")
    expect(page.locator(".nodeTitle h2")).to_have_text("上海")
    addresses = page.locator(".nodeAddresses details")
    addresses.locator("summary").press("Enter")
    expect(addresses.locator("p")).to_have_text("2001:db8:42::2")
    page.get_by_role("button", name="返回概览").click()
    page.get_by_role("button", name="查看 2 条需关注的链路").click()
    expect(page.get_by_label("按监测状态筛选")).to_have_value("attention")
    expect(page.locator(".linkRow")).to_have_count(2)
    expect(page.locator(".linkRow[data-tone=critical]")).to_have_count(1)
    expect(page.locator(".linkRow[data-tone=warning]")).to_have_count(1)


@pytest.mark.parametrize("panel", ["empty"], indirect=True)
def test_hidden_map_stops_and_resumes_without_pausing_fullscreen(network):
    page = network
    page.set_viewport_size({"width": 1366, "height": 840})
    page.emulate_media(reduced_motion="no-preference")
    workspace = page.locator(".workspaceContent")
    workspace.locator(".topologyFlowNode", has_text="杭州").click()
    head = workspace.locator(".signalHead").first
    expect(head).to_have_css("animation-play-state", "running")

    # 弹窗覆盖的背景图和当前全屏图共用动效偏好，但各自判断可见性。
    page.get_by_role("button", name="全屏", exact=True).click()
    dialog = page.get_by_role("dialog")
    expect(dialog.locator(".signalHead").first).to_have_css("animation-play-state", "running")
    expect(head).to_have_css("animation-play-state", "paused")
    dialog.get_by_role("button", name="关闭", exact=True).click()
    expect(dialog).to_have_count(0)
    expect(head).to_have_css("animation-play-state", "running")

    page.set_viewport_size({"width": 1366, "height": 375})
    workspace.evaluate("el => el.scrollTop = el.scrollHeight")
    expect(workspace.locator(".topologyCanvas")).not_to_be_in_viewport()
    expect(head).to_have_css("animation-play-state", "paused")
    workspace.evaluate("el => el.scrollTop = 0")
    expect(head).to_have_css("animation-play-state", "running")
