"""用临时主控验证一次选择、旧地域零改写和拓扑自动归并。"""

from urllib.parse import urljoin

import pytest
from playwright.sync_api import expect

from browser_accessibility import audit, axe_script as axe_script
from browser_topology import multi as multi, shot
from browser_web_forms import button, write_to
from browser_workflows import browser as browser, engine as engine, panel as panel
from link42_api import main, models
from network_records import sample_nodes
from visual_workflows import check_layout

pytestmark = pytest.mark.parametrize("panel", ["empty"], indirect=True)


def original_values():
    with main.SessionLocal() as db:
        return [(n.region, n.topology_x, n.topology_y, n.topology_locked)
                for n in db.query(models.Node).order_by(models.Node.id)]


def test_automatic_groups_in_dense_legacy_topology_are_read_only(multi):
    page = multi
    places = [
        "杭州", "上海", "长沙", "广州", "深圳", "Tokyo", "大阪", " HK ", "香港", "法兰克福",
        "Hong Kong", "香港", "HKG", "香港", "中国香港", "英国", "香港", "巴黎", "德国",
    ]
    with main.SessionLocal.begin() as db:
        for number, value in enumerate(places, 1):
            db.get(models.Node, number).region = value
        first = db.get(models.Node, 1)
        first.topology_x, first.topology_y, first.topology_locked = 350, 170, True
    saved = original_values()
    writes = []
    page.on("request", lambda req: writes.append(req.method) if req.method in {"PATCH", "POST", "PUT", "DELETE"} else None)
    page.reload()
    directory = page.locator(".nodeDirectory")
    expect(directory.locator(".nodeGroup")).to_have_count(4)
    search = directory.get_by_label("搜索节点")
    search.fill("香港")
    expect(directory.locator(".directoryNode")).to_have_count(8)
    search.fill("Hong Kong")
    expect(directory.locator(".directoryNode")).to_have_count(1)
    search.fill("")
    root = page.locator(".topologyPanel")
    root.locator('[data-mode="groups"]').click()
    mode = root.get_by_label("拓扑分组方式")
    expect(mode).to_have_value("region")
    expect(root.locator(".clusterNode")).to_have_count(4)
    expect(root.locator(".groupBar")).to_contain_text("4 组 · 组内 19 条 · 跨组 8 条")
    root.locator(".clusterNode", has_text="香港").click()
    expect(root.locator(".clusterMembers button")).to_have_count(8)
    expect(root.locator(".clusterMembers")).to_contain_text("Hong Kong")
    for width, height in [(320, 568), (390, 844), (1024, 720), (1440, 960)]:
        check_layout(page, "automatic-groups", width, height)
        expect(root.locator(".clusterCount")).to_have_count(5)
        assert root.locator(".clusterMap").evaluate("""el => {
            const outer = el.getBoundingClientRect()
            const items = [...el.querySelectorAll('.clusterNode,.clusterCount')].map(item => item.getBoundingClientRect())
            return items.every((a, i) => a.left >= outer.left && a.right <= outer.right && a.top >= outer.top &&
                a.bottom <= outer.bottom && items.slice(i+1).every(b =>
                    a.right <= b.left || b.right <= a.left || a.bottom <= b.top || b.bottom <= a.top))
        }"""), width
    shot(root, "automatic-topology")
    mode.select_option("original")
    expect(root.locator(".clusterNode")).to_have_count(len({p.strip() for p in places}))
    mode.select_option("network")
    expect(mode).to_have_value("network")
    assert original_values() == saved
    assert not writes


@pytest.fixture
def legacy(panel):
    page = panel
    page.locator(".welcomePanel").wait_for()
    page.emulate_media(reduced_motion="reduce")
    with main.SessionLocal.begin() as db:
        nodes = sample_nodes(db, 5)
        for i, (node, region) in enumerate(zip(nodes, [" HK ", "Hong Kong", "家庭网络", "沪日专线", None], strict=True)):
            node.name, node.region = "接入点-" + str(i + 1), region
    page.reload()
    expect(page.locator(".directoryNode")).to_have_count(5)
    return page


def test_edit_legacy_location_with_mouse_and_keyboard(legacy, axe_script):
    page = legacy
    page.set_viewport_size({"width": 1440, "height": 960})
    expect(page.locator(".nodeGroup")).to_have_count(4)
    root = page.locator(".topologyPanel")
    root.locator('[data-mode="groups"]').click()
    grouping = root.get_by_label("拓扑分组方式")
    expect(grouping).to_have_value("network")
    root.locator(".clusterNode").first.click()
    button(page, "编辑节点 接入点-1").click()
    dialog = page.get_by_role("dialog")
    region = dialog.get_by_role("combobox", name="节点地域")
    expect(region).to_have_value(" HK ")
    expect(dialog).to_contain_text("自动归入「香港」")
    region.click()
    options = dialog.get_by_role("listbox", name="可选地域")
    expect(options.get_by_role("option", name="香港", exact=True)).to_have_count(1)
    expect(options.get_by_role("option", name="家庭网络")).to_have_count(1)
    check_layout(page, "choose-region", 1440, 960)
    shot(dialog, "region-picker")
    if page.context.browser.browser_type.name == "chromium":
        audit(page, axe_script, "搜索地域")
    region.fill("tok")
    expect(options.get_by_role("option", name="东京")).to_be_visible()
    region.press("Escape")
    expect(dialog).to_be_visible()
    expect(region).to_have_value(" HK ")
    region.fill("guang")
    dialog.locator("[name=name]").click()
    expect(region).to_have_value(" HK ")
    with page.expect_response(write_to("/api/nodes/1", "PATCH")) as unchanged:
        button(dialog, "保存节点").click()
    assert "region" not in unchanged.value.request.post_data_json
    assert original_values()[0][0] == " HK "
    expect(button(dialog, "保存节点")).to_be_enabled()
    region.fill("guangzhou")
    region.press("Enter")
    expect(region).to_have_value("广州")
    expect(dialog).to_contain_text("自动归入「内地」")
    with page.expect_response(write_to("/api/nodes/1", "PATCH")) as edited:
        button(dialog, "保存节点").click()
    assert edited.value.request.post_data_json["region"] == "广州"
    assert original_values()[0][0] == "广州"
    button(dialog, "关闭").click()
    expect(page.locator(".nodeGroup", has_text="内地")).to_have_count(1)
    expect(grouping).to_have_value("region")
    expect(root.locator(".clusterNode", has_text="内地")).to_have_count(1)
    button(page, "编辑节点 接入点-1").click()
    button(dialog, "清空节点地域").click()
    with page.expect_response(write_to("/api/nodes/1", "PATCH")) as cleared:
        button(dialog, "保存节点").click()
    assert cleared.value.request.post_data_json["region"] is None
    button(dialog, "关闭").click()
    expect(grouping).to_have_value("network")


def test_first_node_needs_only_one_region_choice(panel):
    page = panel
    page.set_viewport_size({"width": 1366, "height": 920})
    page.locator(".welcomePanel button").click()
    dialog = page.get_by_role("dialog")
    dialog.locator("[name=name]").fill("关东接入")
    dialog.locator("[name=controller_url]").fill("https://controller.example.org")
    dialog.locator("[name=endpoint_ip_draft]").fill("192.0.2.1")
    button(dialog, "展开地域列表").click()
    dialog.get_by_role("option", name="东京 日本", exact=True).click()
    expect(dialog.locator("[name=region]")).to_have_value("东京")
    expect(dialog).to_contain_text("自动归入「日本」")
    shot(dialog, "region-create")
    with page.expect_response(write_to("/api/nodes")) as response:
        button(dialog, "创建节点").click()
    assert response.value.request.post_data_json["region"] == "东京"
    assert response.value.json()["node"]["region"] == "东京"
    button(dialog, "完成").click()
    expect(page.locator(".nodeGroup .groupToggle")).to_contain_text("日本")
    assert original_values()[0][0] == "东京"


def test_mobile_dark_picker_and_unknown_locations(legacy, axe_script):
    page = legacy
    button(page, "切换到夜间模式").click()
    page.set_viewport_size({"width": 390, "height": 844})
    button(page, "节点列表").click()
    button(page, "编辑节点 接入点-3").click()
    dialog = page.get_by_role("dialog")
    field = dialog.get_by_role("combobox", name="节点地域")
    expect(field).to_have_value("家庭网络")
    button(dialog, "展开地域列表").click()
    for width, height in [(390, 844), (320, 568)]:
        check_layout(page, "region-mobile", width, height)
        assert dialog.locator(".regionChoices").evaluate("""el => {
            const rect = el.getBoundingClientRect()
            return rect.bottom <= window.innerHeight && rect.top >= 0 && el.scrollWidth <= el.clientWidth
        }""")
    if page.context.browser.browser_type.name == "chromium":
        audit(page, axe_script, "手机地域列表")
    dialog.get_by_role("option", name="东京 日本", exact=True).click()
    expect(field).to_have_value("东京")
    field.fill("成都实验室")
    expect(dialog.get_by_role("listbox")).to_contain_text("自定义")
    field.press("Enter")
    with page.expect_response(write_to("/api/nodes/3", "PATCH")) as saved:
        button(dialog, "保存节点").click()
    assert saved.value.request.post_data_json["region"] == "成都实验室"
    assert original_values()[2][0] == "成都实验室"
    assert original_values()[3][0] == "沪日专线"


def test_long_legacy_location_survives_an_unrelated_edit(legacy):
    page = legacy
    prior = "A\r\n" + "老机房" * 32
    with main.SessionLocal.begin() as db:
        db.get(models.Node, 2).region = prior
    page.reload()
    button(page, "编辑节点 接入点-2").click()
    dialog = page.get_by_role("dialog")
    dialog.locator("[name=name]").fill("另一个名称")
    with page.expect_response(write_to("/api/nodes/2", "PATCH")) as saved:
        button(dialog, "保存节点").click()
    assert "region" not in saved.value.request.post_data_json
    assert original_values()[1][0] == prior


def test_touch_pick_without_typing(legacy, engine):
    origin = urljoin(legacy.url, "/")
    with engine.new_context(
        storage_state=legacy.context.storage_state(), service_workers="block", locale="zh-CN",
        has_touch=True, is_mobile=engine.browser_type.name != "firefox", device_scale_factor=2,
        viewport={"width": 390, "height": 844},
    ) as mobile:
        legacy.close()
        page = mobile.new_page()
        page.set_default_timeout(10000)
        page.route(lambda url: not url.startswith(origin), lambda route: route.abort())
        page.goto(origin)
        button(page, "节点列表").tap()
        button(page, "编辑节点 接入点-5").tap()
        dialog = page.get_by_role("dialog")
        button(dialog, "展开地域列表").tap()
        dialog.get_by_role("option", name="广州 内地", exact=True).tap()
        expect(dialog.get_by_role("combobox", name="节点地域")).to_have_value("广州")
        expect(dialog).to_contain_text("自动归入「内地」")
        with page.expect_response(write_to("/api/nodes/5", "PATCH")) as saved:
            button(dialog, "保存节点").tap()
        assert saved.value.request.post_data_json["region"] == "广州"
        assert original_values()[4][0] == "广州"
