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
    expect(heads).to_have_count(5)
    expect(heads.first).to_be_visible()
    # 实际 SVG 笔画应沿曲线移动，不只是在节点上显示动画样式。
    page.wait_for_function("""() => {
        const head = document.querySelector('.signalHead')
        const offset = getComputedStyle(head).strokeDashoffset
        return new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(() =>
            resolve(offset !== getComputedStyle(head).strokeDashoffset))))
    }""")
    page.get_by_role("button", name="暂停动效").click()
    expect(heads.first).to_be_hidden()
    assert page.evaluate("document.getAnimations().length") == 0
    page.reload()
    expect(page.get_by_role("button", name="开启动效")).to_be_visible()
    expect(heads.first).to_be_hidden()
    page.get_by_role("button", name="开启动效").click()
    expect(heads.first).to_be_visible()
    page.locator(".topologyFlowNode", has_text="上海").hover()
    expect(page.locator(".topologyFlowNode.related")).to_have_count(2)
    expect(page.locator(".topologyEdgeLabel.related")).to_have_count(1)
    expect(page.locator(".mapHelp")).to_contain_text("上海")
    check_layout(page, "trace", 1440, 920)
    page.get_by_role("button", name="收起节点列表").click()
    expect(page.locator(".nodeDirectory")).to_be_hidden()
    expect(page.locator(".topologyFlowNode.related")).to_have_count(0)
    page.get_by_role("button", name="展开节点列表").click()
    expect(page.locator(".nodeDirectory")).to_be_visible()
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
    page.wait_for_function("document.querySelector('.networkGlobe canvas').width > 300")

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
