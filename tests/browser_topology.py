"""拓扑交互经过临时数据库、主控读取模型与生产构建，不接触实际网络。"""

import os
from pathlib import Path

import pytest
from playwright.sync_api import expect

from browser_accessibility import audit, axe_script as axe_script
from browser_workflows import browser as browser, engine as engine, panel as panel
from link42_api import main
from network_records import sample_links, sample_nodes
from visual_workflows import check_layout

pytestmark = pytest.mark.parametrize("panel", ["empty"], indirect=True)

PAIRS = "ab bc bd be bf bg cd de dh ei fj fg gf fk gi hi hl hk il ik im in io kp lq pr ps".split()
NAMES = [
    "杭州 · 主机", "沪日专线", "长沙移动", "广州 · 云", "便携路由", "东京 · 01", "东京 · 02", "香港交换",
    "香港 · 核心 01", "法兰克福", "香港中继", "香港 · 04", "香港 · 03", "香港 · 02", "香港专线",
    "伦敦中继", "香港互联", "巴黎", "德国 · 02",
]


@pytest.fixture
def multi(panel):
    page = panel
    page.locator(".welcomePanel").wait_for()
    page.emulate_media(reduced_motion="reduce")
    page.set_viewport_size({"width": 1440, "height": 960})
    with main.SessionLocal.begin() as db:
        nodes = sample_nodes(db, 19)
        for i, node in enumerate(nodes):
            node.name = NAMES[i]
            node.region = "内地" if i < 5 else "日本" if i in (5, 6) else "欧洲" if i in (9, 15, 17, 18) else "香港"
        endpoints = [(ord(a) - 96, ord(b) - 96) for a, b in PAIRS]
        sample_links(db, nodes, samples=15, endpoints=endpoints)
        probe = main.models.LinkMonitorSample
        # 同一对节点的两条链路中仅一条失败，另有一对完全失败。
        for i in (PAIRS.index("gf"), PAIRS.index("pr")):
            for item in db.query(probe).filter(probe.monitor_id.in_([i * 2 + 1, i * 2 + 2])):
                item.success, item.latency_ms = False, None
    page.reload()
    expect(page.locator(".topologyFlowNode")).to_have_count(19)
    expect(page.locator(".topologyTitle")).to_contain_text("27 条链路")
    return page


def shot(root, name):
    if path := os.getenv("LINK42_SCREENSHOTS"):
        root.screenshot(path=Path(path) / (name + ".png"), animations="disabled")


def test_wide_and_mobile_fullscreen(multi):
    page = multi
    page.set_viewport_size({"width": 2560, "height": 1229})
    page.get_by_role("button", name="切换到夜间模式").click()
    page.get_by_role("button", name="全屏", exact=True).click()
    dialog = page.get_by_role("dialog")
    expect(dialog.locator('[data-scale="normal"]')).to_have_count(1)
    expect(dialog.locator(".topologyEdgeLabel.critical")).to_contain_text("100.0%")
    expect(dialog.locator('.topologyEdgeLabel.warning[data-link-id="nodes-6-7"]')).to_have_text("1/2 不可达")
    assert dialog.evaluate("""el => {
        const bounds = el.querySelector('.topologyPlane').getBoundingClientRect()
        const rects = Array.from(el.querySelectorAll('.topologyFlowNode,.topologyEdgeLabel'), item =>
            item.getBoundingClientRect())
        return rects.every((a, i) => a.left >= bounds.left && a.right <= bounds.right &&
            a.top >= bounds.top && a.bottom <= bounds.bottom && rects.slice(i + 1).every(b =>
                a.right <= b.left || a.left >= b.right || a.bottom <= b.top || a.top >= b.bottom))
    }""")
    shot(dialog, "panorama")
    dialog.locator('.topologyFlowNode[data-id="9"]').click()
    page.mouse.move(2, 2)
    expect(dialog.locator(".topologyNode.related")).to_have_count(9)
    shot(dialog, "panorama-focus")
    dialog.get_by_role("button", name="取消锁定").click()
    page.set_viewport_size({"width": 390, "height": 844})
    dialog.locator(".zoomGroups .clusterNode", has_text="日本").click()
    grouping = dialog.get_by_label("拓扑分组方式")
    expect(grouping).to_have_value("region")
    expect(dialog.locator(".clusterMembers button")).to_have_count(2)
    grouping.select_option("network")
    dialog.locator(".clusterNode", has_text="东京").click()
    expect(dialog.locator(".clusterMembers button")).to_have_count(3)
    dialog.locator('[data-mode="issues"]').click()
    dialog.locator(".issueRow", has_text="wg13").click()
    expect(dialog.locator(".selectedInterface")).to_be_visible()
    expect(dialog.locator(".selectedInterface")).to_contain_text("wg13")
    expect(dialog.locator(".topologyNode.related")).to_have_count(2)
    shot(dialog, "mobile-tunnel")
    dialog.get_by_role("button", name="取消锁定").click()
    expect(dialog.locator(".zoomGroups")).to_be_visible()
    expect(dialog.locator(".zoomGroups .clusterNode", has_text="东京")).to_have_count(1)
    dialog.get_by_role("button", name="展开全部节点").click()
    expect(dialog.locator(".topologyNode").first).to_be_visible()
    expect(dialog.locator(".react-flow__edge")).to_have_count(26)


def test_focus_peer_and_fault_location(multi):
    page = multi
    root = page.locator(".topologyPanel")
    expect(root.locator(".react-flow__edge")).to_have_count(26)
    shot(root, "network")
    core = root.locator('.topologyFlowNode[data-id="9"]')
    core.hover()
    expect(root.locator(".topologyNode.related")).to_have_count(9)
    core.click()
    page.mouse.move(2, 2)
    expect(root.locator(".topologyNode.related")).to_have_count(9)
    expect(root.locator(".selectionSummary")).to_contain_text("8 个对端 · 8 条链路")
    shot(root, "focus")
    root.get_by_role("button", name="全屏", exact=True).click()
    dialog = page.get_by_role("dialog")
    expect(dialog.locator(".topologyNode.related")).to_have_count(9)
    page.keyboard.press("Escape")
    expect(dialog).to_be_visible()
    expect(dialog.locator(".selectedBar")).to_have_count(0)
    shot(dialog, "full")
    page.keyboard.press("Escape")
    expect(dialog).to_have_count(0)
    core.press("Space")
    root.get_by_role("button", name="只看直连").click()
    expect(root.locator(".peerTile")).to_have_count(8)
    assert root.evaluate("""el => [...el.querySelectorAll('.directWires')].every(svg => {
        const side = svg.classList.contains('left') ? 'left' : 'right'
        const buttons = el.querySelectorAll('.directPeers.' + side + ' .peerTile')
        return [...svg.querySelectorAll('.react-flow__edge-path')].every((path, i) => {
            const pt = path.getPointAtLength(path.getTotalLength()).matrixTransform(path.getScreenCTM())
            const rect = buttons[i].getBoundingClientRect()
            return Math.abs(pt.y - rect.top - rect.height/2) < 2
                && Math.abs(pt.x - (side === 'left' ? rect.right : rect.left)) < 2
        })
    })""")
    shot(root, "direct")
    root.locator('[data-neighbor="7"] .peerSelect').click()
    expect(root.locator(".directCenter")).to_contain_text("东京 · 02")
    root.get_by_role("button", name="上一个节点").click()
    expect(root.locator(".directCenter")).to_contain_text("香港 · 核心 01")
    root.get_by_label("选择直连节点").select_option("6")
    expect(root.locator(".directBar")).to_contain_text("4 个对端 · 5 条链路")
    twin = root.locator('[data-neighbor="7"]')
    expect(twin).to_contain_text("1/2 不可达")
    twin.locator(".peerDetail").click()
    expect(dialog.locator(".pickerOptions button")).to_have_count(2)
    expect(dialog.locator(".qualityTag.critical")).to_have_count(1)
    expect(dialog.locator(".qualityTag.healthy")).to_have_count(1)
    shot(dialog, "parallel")
    page.keyboard.press("Escape")
    root.locator('[data-mode="issues"]').click()
    expect(root.locator(".issueRow")).to_have_count(3)
    expect(root.locator(".issueRow.critical")).to_have_count(2)
    shot(root, "issues")
    root.locator(".issueRow", has_text="东京 · 01").click()
    expect(root.locator(".topologyNode.related")).to_have_count(2)
    expect(root.locator("g.topologyEdge.related.critical")).to_have_count(1)
    expect(root.locator(".selectedBar")).to_contain_text("wg13")
    shot(root, "located")
    root.get_by_role("button", name="取消锁定").click()
    expect(root.locator(".topologyNode.related")).to_have_count(0)


def test_groups_and_matrix(multi):
    page = multi
    root = page.locator(".topologyPanel")
    root.locator('[data-mode="groups"]').click()
    root.locator(".clusterNode").first.wait_for()
    shot(root, "groups")
    expect(root.get_by_label("拓扑分组方式")).to_have_value("region")
    expect(root.locator(".clusterNode")).to_have_count(4)
    root.locator(".clusterNode", has_text="日本").click()
    expect(root.locator(".clusterMembers button")).to_have_count(2)
    root.get_by_role("button", name="编辑分组标签", exact=True).click()
    root.get_by_label("东京 · 01 的运营商").fill("专线甲")
    root.get_by_label("香港交换 的自定义标签").fill("转接点")
    root.get_by_label("东京 · 02 的自定义标签").fill("转接点")
    root.get_by_role("button", name="保存分组").click()
    page.reload()
    root.locator('[data-mode="groups"]').click()
    root.get_by_label("拓扑分组方式").select_option("carrier")
    root.locator(".clusterNode", has_text="专线甲").click()
    expect(root.locator(".clusterMembers button")).to_have_count(1)
    root.get_by_label("拓扑分组方式").select_option("tag")
    root.locator(".clusterNode", has_text="转接点").click()
    expect(root.locator(".clusterMembers button")).to_have_count(2)
    root.locator(".clusterLinks button").first.click()
    expect(root.locator(".topologyNode.related")).to_have_count(2)
    root.locator('[data-mode="matrix"]').click()
    expect(root.locator(".matrixCell")).to_have_count(19 * 19)
    expect(root.locator(".matrixCell:not(.none)")).to_have_count(52)
    root.locator('[data-cell="0-0"]').press("ArrowRight")
    expect(root.locator('[data-cell="0-1"]')).to_be_focused()
    twin = root.locator(".matrixCell", has_text="×2")
    expect(twin).to_have_count(2)
    twin.first.hover()
    expect(root.locator(".matrixSelection")).to_contain_text("1/2 不可达")
    shot(root, "matrix")
    twin.first.click()
    expect(root.locator(".topologyNode.related")).to_have_count(2)
    expect(root.locator(".selectedBar")).to_contain_text("查看 2 条链路")


def test_refresh_keeps_selected_tunnel_and_camera(multi):
    page = multi
    root = page.locator(".topologyPanel")
    root.locator('[data-mode="issues"]').click()
    root.locator(".issueRow", has_text="wg13").click()
    expect(root.locator(".selectedBar .routeStatus")).to_have_text("不可达")
    root.get_by_role("button", name="放大", exact=True).click()
    expect(root.locator('[data-scale="detail"]')).to_have_count(1)
    expect(root.locator(".react-flow__edge g.related")).to_have_count(1)
    expect(root.locator("g.topologyEdge.related.critical")).to_have_count(1)
    view = root.locator(".react-flow__viewport")
    transform = view.evaluate("el => el.style.transform")
    position = root.locator(".topologyFlowNode").evaluate_all("rows => rows.map(el => el.style.transform)")
    with main.SessionLocal.begin() as db:
        probe = main.models.LinkMonitorSample
        i = PAIRS.index("gf")
        for item in db.query(probe).filter(probe.monitor_id.in_([i * 2 + 1, i * 2 + 2])):
            item.success, item.latency_ms = True, 8.0
    page.get_by_role("button", name="刷新", exact=True).click()
    expect(root.locator(".selectedBar .routeStatus")).to_have_text("正常")
    expect(root.locator(".selectedBar")).to_contain_text("wg13")
    expect(root.locator(".selectedBar")).to_contain_text("8ms / 0%")
    expect(root.locator("g.topologyEdge.related.healthy")).to_have_count(1)
    expect(root.locator('[data-mode="issues"] b')).to_have_text("2")
    assert view.evaluate("el => el.style.transform") == transform
    assert root.locator(".topologyFlowNode").evaluate_all("rows => rows.map(el => el.style.transform)") == position


def test_zoom_levels_and_drag(multi):
    page = multi
    root = page.locator(".topologyPanel")
    zoom_in = root.get_by_role("button", name="放大", exact=True)
    zoom_out = root.get_by_role("button", name="缩小", exact=True)
    for _ in range(8):
        if root.locator('[data-scale="groups"]').count():
            break
        zoom_out.click()
    expect(root.locator(".zoomGroups .clusterNode").first).to_be_visible()
    expect(root.locator(".topologyNode").first).to_be_hidden()
    shot(root, "zoom-groups")
    zoom_in.click()
    expect(root.locator('[data-scale="brief"]')).to_have_count(1)
    expect(root.locator(".topologyEdgeLabel.healthy")).to_have_count(0)
    expect(root.locator(".nodeText small").first).to_be_hidden()
    for _ in range(7):
        if root.locator('[data-scale="detail"]').count():
            break
        zoom_in.click()
    expect(root.locator(".react-flow__edge")).to_have_count(27)
    expect(root.locator('.react-flow__edge[data-id^="tunnel-"]')).to_have_count(2)
    root.get_by_role("button", name="适应画布").click()
    node = root.locator('.topologyFlowNode[data-id="9"]')
    before = node.bounding_box()
    with page.expect_response(lambda r: r.request.method == "PATCH" and "/topology-position" in r.url) as response:
        page.mouse.move(before["x"] + 30, before["y"] + 12)
        page.mouse.down()
        page.mouse.move(before["x"] + 70, before["y"] + 24, steps=7)
        page.mouse.up()
    assert response.value.ok
    expect(root.locator(".selectedBar")).to_have_count(0)
    expect(root.get_by_role("button", name="还原拓扑")).to_be_enabled()
    page.reload()
    expect(root.get_by_role("button", name="还原拓扑")).to_be_enabled()
    with main.SessionLocal() as db:
        point = db.get(main.models.Node, 9)
        assert point.topology_locked and point.topology_x != 420
    root.get_by_role("button", name="还原拓扑").click()
    page.get_by_role("button", name="确认还原").click()
    expect(page.get_by_role("dialog")).to_have_count(0)
    expect(root.get_by_role("button", name="还原拓扑")).to_be_disabled()
    with main.SessionLocal() as db:
        point = db.get(main.models.Node, 9)
        assert not point.topology_locked and point.topology_x is point.topology_y is None


def test_large_hub_and_matrix_pages(panel):
    page = panel
    page.locator(".welcomePanel").wait_for()
    page.emulate_media(reduced_motion="reduce")
    page.set_viewport_size({"width": 1440, "height": 960})
    with main.SessionLocal.begin() as db:
        sample_links(db, sample_nodes(db, 48), samples=1)
    page.reload()
    root = page.locator(".topologyPanel")
    expect(root.locator(".topologyFlowNode")).to_have_count(48)
    root.locator('[data-mode="direct"]').click()
    expect(root.locator(".peerTile")).to_have_count(47)
    expect(root.locator(".directBar")).to_contain_text("47 个对端 · 47 条链路")
    search = root.get_by_label("筛选直连对端")
    expect(search).to_be_in_viewport()
    expect(root.locator(".directCenter")).to_be_in_viewport()
    shot(root, "large-direct")
    search.fill("node-48")
    expect(root.locator(".peerTile")).to_have_count(1)
    search.fill("wg47")
    expect(root.locator(".peerSelect")).to_contain_text("node-48")
    root.locator(".peerSelect").click()
    expect(root.locator(".directCenter")).to_contain_text("node-48")
    root.locator('[data-mode="matrix"]').click()
    expect(root.locator(".matrixCell")).to_have_count(32 * 32)
    root.get_by_label("列", exact=True).select_option("32")
    expect(root.locator(".matrixCell")).to_have_count(32 * 16)
    expect(root.locator('[data-cell="0-15"]')).to_have_accessible_name(
        "杭州 ↔ node-48 · 正常，延迟 202ms，丢包率 0%"
    )
    root.get_by_label("行", exact=True).select_option("32")
    expect(root.locator(".matrixCell")).to_have_count(16 * 16)
    root.get_by_label("列", exact=True).select_option("0")
    expect(root.locator(".matrixCell")).to_have_count(16 * 32)
    page.set_viewport_size({"width": 320, "height": 690})
    root.get_by_label("矩阵行节点").select_option("0")
    root.get_by_label("矩阵列节点").select_option("47")
    expect(root.get_by_label("列", exact=True)).to_have_value("32")
    expect(root.get_by_label("行", exact=True)).to_have_value("0")
    expect(root.locator('[data-cell="0-15"]')).to_have_attribute("data-selected", "true")
    expect(root.locator('[data-cell="0-15"]')).to_be_in_viewport()
    expect(root.locator(".matrixSelection")).to_contain_text("杭州 ↔ node-48")
    shot(root, "large-matrix-320")
    root.get_by_role("button", name="定位", exact=True).click()
    expect(root.locator(".selectedBar")).to_contain_text("node-48")
    expect(root.locator(".topologyNode.related")).to_have_count(2)
    page.keyboard.press("Escape")
    expect(root.locator(".selectedBar")).to_have_count(0)
    expect(root.locator(".zoomGroups")).to_be_visible()


def test_dense_grid_keeps_neighbors_in_frame(panel):
    page = panel
    page.locator(".welcomePanel").wait_for()
    page.set_viewport_size({"width": 1440, "height": 920})
    page.emulate_media(reduced_motion="reduce")
    with main.SessionLocal.begin() as db:
        nodes = sample_nodes(db, 96)
        endpoints = [(i, 1 + (i - 1 + step) % 96) for i in range(1, 97) for step in (1, 5, 11, 27)]
        sample_links(db, nodes, samples=1, endpoints=endpoints)
    page.reload()
    root = page.locator(".topologyPanel")
    expect(root.locator(".zoomGroups")).to_be_visible()
    expect(root.locator(".topologyTitle")).to_contain_text("384 条链路")
    expect(root.locator(".react-flow__edge")).to_have_count(0)
    root.get_by_role("button", name="展开全部节点").click()
    expect(root.locator(".react-flow__edge")).to_have_count(384)
    root.get_by_label("定位节点").select_option("1")
    expect(root.locator(".topologyNode.related")).to_have_count(9)
    expect(root.locator(".react-flow__edge")).to_have_count(8)
    expect(root.locator(".selectedBar")).to_contain_text("8 个对端 · 8 条链路")
    shot(root, "grid-locked")
    assert root.evaluate("""el => {
        const area = el.querySelector('.topologyPlane').getBoundingClientRect()
        return [...el.querySelectorAll('.topologyNode.related')].every(node => {
            const b = node.getBoundingClientRect()
            return b.left >= area.left && b.right <= area.right && b.top >= area.top && b.bottom <= area.bottom
        })
    }""")
    root.get_by_role("button", name="只看直连").click()
    expect(root.locator(".peerTile")).to_have_count(8)
    root.locator('[data-mode="matrix"]').click()
    root.get_by_label("矩阵行节点").select_option("0")
    root.get_by_label("矩阵列节点").select_option("95")
    expect(root.locator(".matrixSelection")).to_contain_text("杭州 ↔ node-96")
    root.get_by_role("button", name="定位", exact=True).click()
    expect(root.locator(".topologyNode.related")).to_have_count(2)
    expect(root.locator(".react-flow__edge")).to_have_count(1)


def test_viewports_and_accessibility(multi, axe_script):
    page = multi
    root = page.locator(".topologyPanel")
    for width in [1366, 851, 390, 320]:
        if width == 390:
            page.get_by_role("button", name="切换到夜间模式").click()
        for mode in ["all", "direct", "groups", "matrix", "issues"]:
            root.locator(f'[data-mode="{mode}"]').click()
            expect(root.locator(".topologyCanvas" if mode == "all" else f'[data-view="{mode}"]')).to_be_visible()
            check_layout(page, f"multi-{mode}", width, 840)
            shot(root, f"{mode}-{width}")
            overflow = root.evaluate("""el => [...el.querySelectorAll(
                '.topologyHeader, .topologyModes, .topologyBar, .topologyScroll:not(.matrixScroll), .topologyFoot, .clusterInfo'
            )].filter(box => box.clientWidth + 1 < box.scrollWidth).map(box => box.className)""")
            assert not overflow, (width, mode, overflow)
            if width in (1366, 390):
                audit(page, axe_script, f"multi-{mode}-{width}")
