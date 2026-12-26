"""通过真实回环 API 检查换端、延迟导入和重新提交。不执行生成的节点任务。"""

import re
from secrets import token_hex

import pytest
from playwright.sync_api import expect

from browser_accessibility import audit, axe_script as axe_script
from browser_plugins import screenshot, select_node
from browser_web_forms import button, fixture_interface, select_interface, write_to
from browser_workflows import browser as browser, engine as engine, panel as panel
from http_fixtures import register
from link42_api import main, models


pytestmark = pytest.mark.parametrize("panel", ["empty"], indirect=True)
CREATE = "/api/nodes/1/wireguard/managed-links"


@pytest.fixture(autouse=True)
def nodes(browser):
    for number, name in enumerate(("杭州", "上海", "深圳"), start=1):
        register(browser, name, f"192.0.2.{number}")


def start(page, protocol):
    select_node(page, "杭州")
    button(page, "创建受管连接").click()
    dialog = page.get_by_role("dialog")
    dialog.get_by_role("button", name=re.compile("^" + protocol)).click()
    field(dialog, "peer_node_id").select_option(label="上海")
    return dialog


def field(dialog, name):
    return dialog.locator(f"[name={name}]")


def fill(dialog, **fields):
    for name, value in fields.items():
        field(dialog, name).fill(value)


def address(dialog, name, value):
    control = field(dialog, name).locator("..").get_by_role("combobox")
    control.fill(value)
    control.press("Tab")
    expect(field(dialog, name)).to_have_value(value)


def test_new_link_switch_removes_peer_options_and_secret_before_auto_port_allocation(panel, axe_script):
    page = panel
    with main.SessionLocal.begin() as session:
        session.add(models.PortInventoryEntry(node_id=1, protocol="UDP", port=51820))
    dialog = start(page, "WireGuard")
    fill(dialog, local_interface_name="wg-home", local_tunnel_ips="10.42.0.1/32",
         local_interface_custom_config="PostUp = echo local", mtu="1350",
         peer_interface_name="wg-stale", peer_tunnel_ips="10.42.0.2/32",
         peer_listen_port="51111", peer_endpoint_port="61111",
         local_allowed_ips="10.80.0.0/16", peer_allowed_ips="10.81.0.0/16",
         local_peer_custom_config="Endpoint = stale.example:51234",
         peer_interface_custom_config="PostUp = echo stale", peer_peer_custom_config="# stale")
    mode = dialog.get_by_label("中间层类型")
    mode.select_option("udp2raw")
    secret = token_hex(24)
    fill(dialog, udp2raw_password=secret, udp2raw_server_connect_host="192.0.2.2", udp2raw_client_listen_port="23001")
    field(dialog, "peer_node_id").select_option(label="深圳")
    expect(mode).to_have_value("none")
    mode.select_option("udp2raw")
    for name in ["udp2raw_password", "udp2raw_server_connect_host", "udp2raw_client_listen_port"]:
        expect(field(dialog, name)).to_have_value("")
    mode.select_option("none")
    for name in ["peer_interface_name", "peer_tunnel_ips", "peer_listen_port", "peer_endpoint_port",
                 "peer_interface_custom_config", "local_peer_custom_config", "peer_peer_custom_config",
                 "local_allowed_ips", "peer_allowed_ips"]:
        expect(field(dialog, name)).to_have_value("")
    expect(field(dialog, "local_interface_name")).to_have_value("wg-home")
    expect(field(dialog, "local_interface_custom_config")).to_have_value("PostUp = echo local")
    expect(field(dialog, "mtu")).to_have_value("1350")
    expect(field(dialog, "peer_endpoint_host")).to_have_value("192.0.2.3")
    expect(dialog).to_contain_text("自动分配 UDP 监听端口")
    fill(dialog, peer_interface_name="wg-new", peer_tunnel_ips="10.42.0.3/32")
    button(dialog, "接口").click()
    screenshot(page, "wireguard-auto-port")
    audit(page, axe_script, "wireguard-auto-port")
    with page.expect_response(write_to(CREATE)) as created:
        button(dialog, "创建并启动双方连接").click()
    assert created.value.ok
    payload = created.value.request.post_data_json
    assert payload["peer_node_id"] == 3 and not payload["udp2raw"] and not payload["mimic"]
    assert payload["local_listen_port"] is payload["peer_listen_port"] is None
    assert secret not in str(payload) and "stale" not in str(payload)
    assert payload["local_allowed_ips"] is payload["peer_allowed_ips"] is None
    with main.SessionLocal() as session:
        tasks = session.query(models.AgentTask).filter_by(type="wireguard.apply_config")
        configs = {task.node_id: task.payload["config"] for task in tasks}
    assert set(configs) == {1, 3}
    assert "Endpoint = 192.0.2.3:51820" in configs[1]
    assert "Endpoint = 192.0.2.1:51821" in configs[3]
    assert "PostUp = echo local" in configs[1] and "PostUp" not in configs[3]
    expect(field(dialog, "local_listen_port")).to_have_value("51821")
    expect(field(dialog, "peer_listen_port")).to_have_value("51820")

    # 手动清空两端端口后重新保存，页面须显示服务端实际沿用的端口。
    fill(dialog, local_listen_port="", peer_listen_port="")
    path = f"/api/wireguard/configs/{created.value.json()['local_interface']['id']}/managed-link"
    with page.expect_response(write_to(path, "PATCH")) as updated:
        button(dialog, "保存并下发双方配置").click()
    assert updated.value.ok
    expect(field(dialog, "local_listen_port")).to_have_value("51821")
    expect(field(dialog, "peer_listen_port")).to_have_value("51820")


def test_gre_switch_resets_both_routes_mapping_and_risk_acceptance(panel):
    page = panel
    dialog = start(page, "GRE")
    fill(dialog, local_interface_name="home", peer_interface_name="stale", gre_key="31415",
         local_tunnel_ips="10.42.0.1/32", peer_tunnel_ips="10.42.0.2/32",
         local_routes="10.80.0.0/16", peer_routes="10.81.0.0/16")
    dialog.locator(".advancedDetails summary").click()
    for name, value in [("local_bind_ip", "10.0.0.1"), ("local_remote_ip", "10.0.0.2"),
                        ("peer_bind_ip", "10.0.0.3"), ("peer_remote_ip", "10.0.0.4")]:
        address(dialog, name, value)
    consent = field(dialog, "risk_accepted")
    consent.check()
    field(dialog, "peer_node_id").select_option(label="深圳")
    expect(consent).not_to_be_checked()
    expect(field(dialog, "local_bind_ip")).to_have_value("10.0.0.1")
    expect(field(dialog, "local_interface_name")).to_have_value("home")
    expect(field(dialog, "local_tunnel_ips")).to_have_value("10.42.0.1/32")
    expect(field(dialog, "peer_outer_ip")).to_have_value("192.0.2.3")
    for name in ["peer_interface_name", "peer_tunnel_ips", "gre_key", "local_routes", "peer_routes",
                 "local_remote_ip", "peer_bind_ip", "peer_remote_ip"]:
        expect(field(dialog, name)).to_have_value("")
    fill(dialog, peer_interface_name="new", peer_tunnel_ips="10.42.0.3/32")
    consent.check()
    with page.expect_response(write_to("/api/nodes/1/connections/managed")) as created:
        dialog.locator('button[type="submit"]').click()
    assert created.value.ok
    payload = created.value.request.post_data_json
    assert payload["peer_node_id"] == 3 and "stale" not in str(payload)
    assert payload["local_routes"] == [] and payload["peer_routes"] == []


def start_import(page, *, matched=False):
    # 登录提交后先等会话 Cookie 和目录就绪，再刷新临时库的导入样本。
    expect(button(page, "杭州 192.0.2.1 在线")).to_be_visible()
    with main.SessionLocal.begin() as session:
        left, first, second = [fixture_interface(number, True) for number in (1, 2, 3)]
        left.peers[0].extras = {"custom_config": "# first-node-only"}
        first.extras = {"custom_config": "PostUp = echo first-node-only"}
        first.peers[0].extras = {"custom_config": "# first-node-only"}
        second.name = "wg-south"
        second.peers[0].endpoint_host = "192.0.2.1"
        second.peers[0].endpoint_port = 62001
        second.peers[0].allowed_ips = ["10.42.1.1/32"]
        if matched:
            left.peers[0].endpoint_host = "[2001:DB8:0:0::2]"
            first.peers[0].endpoint_host = "Gate.Example."
            session.get(models.Node, 1).endpoint_ips = ["192.0.2.1", "gate.example"]
            session.get(models.Node, 2).endpoint_ips = ["192.0.2.2", "2001:db8::2"]
        session.add_all([left, first, second])
    page.reload()
    select_node(page, "杭州")
    dialog = select_interface(page, 1)
    button(dialog, "导入为受管连接").click()
    return dialog


def test_import_switch_requires_new_confirmation_and_does_not_reuse_original_peer(panel):
    page = panel
    dialog = start_import(page)
    field(dialog, "peer_node_id").select_option(label="上海")
    remote = dialog.get_by_label("替换对端导入配置")
    remote.select_option(label="wg-east-2")
    authorize = field(dialog, "replace_confirmed")
    mismatch = field(dialog, "force_endpoint_mismatch")
    authorize.check()
    mismatch.check()
    fill(dialog, local_interface_name="wg-local-draft", local_listen_port="51999",
         peer_interface_custom_config="PostUp = echo stale")
    expect(field(dialog, "local_peer_custom_config")).to_have_value("# first-node-only")
    expect(field(dialog, "peer_peer_custom_config")).to_have_value("# first-node-only")
    field(dialog, "peer_node_id").select_option(label="深圳")
    expect(remote).to_have_value("")
    expect(field(dialog, "peer_endpoint_host")).to_have_value("192.0.2.3")
    expect(field(dialog, "peer_endpoint_port")).to_have_value("")
    expect(field(dialog, "local_allowed_ips")).to_have_value("")
    expect(authorize).to_have_count(0)
    expect(button(dialog, "确认替换并启动双方连接")).to_be_disabled()
    remote.select_option(label="wg-south")
    expect(authorize).not_to_be_checked()
    expect(mismatch).not_to_be_checked()
    expect(field(dialog, "local_interface_name")).to_have_value("wg-local-draft")
    expect(field(dialog, "local_listen_port")).to_have_value("51999")
    expect(field(dialog, "local_endpoint_port")).to_have_value("62001")
    expect(field(dialog, "peer_endpoint_port")).to_have_value("51003")
    expect(field(dialog, "local_allowed_ips")).to_have_value("10.42.1.3/30")
    for name in ("local_peer_custom_config", "peer_peer_custom_config", "peer_interface_custom_config"):
        expect(field(dialog, name)).to_have_value("")
    authorize.check()
    mismatch.check()
    with page.expect_response(write_to(CREATE)) as created:
        button(dialog, "确认替换并启动双方连接").click()
    assert created.value.ok
    payload = created.value.request.post_data_json
    assert payload["force_endpoint_mismatch"] and payload["replace_local_interface_id"] == 1
    assert payload["replace_peer_interface_id"] == payload["peer_node_id"] == 3
    assert "first-node-only" not in str(payload) and "stale" not in str(payload)
    with main.SessionLocal() as session:
        assert session.get(models.WireGuardInterface, 2).name == "wg-east-2"
        assert not session.query(models.AgentTask).filter_by(node_id=2).count()


def test_reload_failed_import_and_fill_during_peer_fetch(panel, axe_script):
    page = panel
    dialog = start_import(page, matched=True)
    page.set_viewport_size({"width": 390, "height": 844})
    page.route("**/api/nodes/2/wireguard/configs", lambda route: route.abort(), times=1)
    field(dialog, "peer_node_id").select_option(label="上海")
    remote = dialog.get_by_label("替换对端导入配置")
    submit = button(dialog, "确认替换并启动双方连接")
    expect(button(dialog, "重试对端导入列表")).to_be_visible()
    expect(remote).to_be_disabled()
    expect(submit).to_be_disabled()
    screenshot(page, "wireguard-import-retry-mobile")
    audit(page, axe_script, "wireguard-import-retry-mobile")
    fill(dialog, local_interface_name="wg-local-draft", mtu="1385")
    button(dialog, "重试对端导入列表").click()
    path = "**/api/wireguard/configs/2/peer"
    page.route(path, lambda route: route.abort(), times=1)
    remote.select_option(label="wg-east-2")
    expect(button(dialog, "重试对端 Peer 参数")).to_be_visible()
    expect(submit).to_be_disabled()
    expect(field(dialog, "replace_confirmed")).to_have_count(0)

    def delayed(route):
        response = route.fetch()
        expect(dialog).to_contain_text("正在读取导入参数")
        fill(dialog, peer_interface_name="wg-peer-draft", local_endpoint_port="63522",
             persistent_keepalive="28", local_interface_custom_config="PostUp = echo local")
        route.fulfill(response=response)

    page.route(path, delayed, times=1)
    button(dialog, "重试对端 Peer 参数").click()
    expect(submit).to_be_enabled()
    expect(field(dialog, "local_interface_name")).to_have_value("wg-local-draft")
    expect(field(dialog, "peer_interface_name")).to_have_value("wg-peer-draft")
    expect(field(dialog, "local_endpoint_port")).to_have_value("63522")
    expect(field(dialog, "local_interface_custom_config")).to_have_value("PostUp = echo local")
    expect(field(dialog, "mtu")).to_have_value("1385")
    expect(field(dialog, "persistent_keepalive")).to_have_value("28")
    expect(field(dialog, "peer_peer_custom_config")).to_have_value("# first-node-only")
    # 等价域名和 IPv6 的不同写法无需用户越过安全检查。
    expect(field(dialog, "force_endpoint_mismatch")).to_have_count(0)
    field(dialog, "replace_confirmed").check()
    with page.expect_response(write_to(CREATE)) as created:
        submit.click()
    assert created.value.ok
    payload = created.value.request.post_data_json
    assert not payload["force_endpoint_mismatch"]
    assert payload["persistent_keepalive"] == 28 and payload["local_endpoint_port"] == 63522
    assert payload["local_interface_name"] == "wg-local-draft"
    assert payload["peer_interface_name"] == "wg-peer-draft"


def test_old_peer_response_cannot_populate_the_new_selection(panel):
    page = panel
    dialog = start_import(page)
    peer = field(dialog, "peer_node_id")
    peer.select_option(label="上海")
    remote = dialog.get_by_label("替换对端导入配置")
    fill(dialog, local_interface_name="keep-this")
    completed = []

    def old_detail(route):
        response = route.fetch()
        peer.select_option(label="深圳")
        route.fulfill(response=response)
        completed.append(True)

    page.route("**/api/wireguard/configs/2/peer", old_detail, times=1)
    remote.select_option(label="wg-east-2")
    expect(peer).to_have_value("3")
    remote.select_option(label="wg-south")
    expect(field(dialog, "replace_confirmed")).not_to_be_checked()
    assert completed
    expect(field(dialog, "local_interface_name")).to_have_value("keep-this")
    expect(field(dialog, "peer_interface_name")).to_have_value("wg-south")
    expect(field(dialog, "peer_peer_custom_config")).to_have_value("")
    expect(field(dialog, "local_endpoint_port")).to_have_value("62001")
