"""经真实 HTTP 路由、鉴权中间件、响应模型和临时 SQLite 验证主要工作流。

使用进程内 ASGI 测试客户端，无需侦听端口或启动 Agent。
"""

from http_fixtures import browser as browser, register


def test_http_inventory_node_edits_and_logout(browser):
    agent = register(browser)
    node = f"/api/nodes/{agent['node_id']}"
    updated = browser.patch(node, json={"region": "east"}).raise_for_status().json()
    assert updated["hostname"] == "node" and updated["endpoint_ips"] == ["192.0.2.1"]
    ledger = f"{node}/port-inventory"
    assert browser.get(ledger).raise_for_status().json()["entries"] == []
    browser.put(f"{ledger}/range", json={"range_start": 1000, "range_end": 2000}).raise_for_status()
    entry = browser.post(f"{ledger}/entries", json={"port": 1000, "protocol": "udp"}).raise_for_status().json()
    item = f"{ledger}/entries/{entry['id']}"
    browser.patch(item, json={"purpose": "service_1"}).raise_for_status()
    assert browser.get(ledger, params={"q": "_"}).json()["entries"][0]["protocol"] == "UDP"
    browser.delete(item).raise_for_status()
    assert not browser.get(ledger).json()["entries"]
    browser.post("/api/auth/logout").raise_for_status()
    assert browser.get(ledger).status_code == 401


def test_http_manual_peer_plan_and_task_roundtrip(browser):
    agent = register(browser)
    url = f"/api/nodes/{agent['node_id']}/wireguard/configs"
    payload = {
        "name": "wg-one", "tunnel_ips": ["10.0.0.1/32"], "private_key": "test-local-secret",
        "listen_port": 51234, "table_name": "123",
        "peer": {
            "public_key": "test-public", "preshared_key": "test-shared-secret",
            "endpoint_host": "192.0.2.2", "allowed_ips": ["10.0.0.2/32"], "persistent_keepalive": 0,
        },
    }
    invalid = browser.post(url, json=payload)
    assert invalid.status_code == 422 and "test-local-secret" not in invalid.text and "test-shared-secret" not in invalid.text
    assert browser.get(url).json() == []
    payload["peer"]["endpoint_port"] = 51820
    created = browser.post(url, json=payload).raise_for_status()
    assert created.json()["has_private_key"] is True and "test-local-secret" not in created.text
    interface = f"/api/wireguard/configs/{created.json()['id']}"
    peer = browser.get(f"{interface}/peer").raise_for_status()
    assert peer.json()["has_preshared_key"] is True and "test-shared-secret" not in peer.text
    assert peer.json()["persistent_keepalive"] == 0

    def preview():
        plan = browser.post(f"{interface}/plan-apply").raise_for_status()
        assert "test-local-secret" not in plan.text and "test-shared-secret" not in plan.text
        assert "Table = 123" in plan.json()["diff"]
        return f"/api/change-plans/{plan.json()['id']}"

    def poll():
        return browser.post("/api/agent/tasks/poll", json=agent).raise_for_status().json()["tasks"]

    stale = preview()
    assert poll() == []
    browser.patch(interface, json={"name": "wg-one", "listen_port": 51235}).raise_for_status()
    assert browser.post(f"{stale}/confirm").status_code == 409
    assert browser.get(stale).json()["status"] == "draft" and not poll()
    fresh = preview()
    browser.post(f"{fresh}/confirm").raise_for_status()
    task, = poll()
    assert not poll()
    config = task["payload"]["config"]
    assert "test-local-secret" in config and "test-shared-secret" in config and "ListenPort = 51235" in config
    for _ in range(2):
        browser.post(f"/api/agent/tasks/{task['id']}/result", json={
            "node_id": agent["node_id"], "token": agent["token"],
            "status": "succeeded", "result": {"config": config},
        }).raise_for_status()
    plan = browser.get(fresh).raise_for_status()
    assert plan.json()["status"] == "succeeded"
    assert "test-local-secret" not in plan.text and "test-shared-secret" not in plan.text
    assert browser.get(url).json()[0]["runtime_status"] == "running"


def test_http_both_sides_keep_roles_and_restart_after_interrupted_deployment(browser, monkeypatch):
    """两端轮询互相独立，测试不运行任何真实服务或系统命令。"""

    keys = iter([("one-private", "one-public"), ("two-private", "two-public")])
    monkeypatch.setattr("link42_api.routes.managed_links.generate_wireguard_keypair", lambda: next(keys))
    monkeypatch.setattr("link42_api.routes.managed_links.generate_preshared_key", lambda: "shared-test-value")
    agents = [register(browser, f"node{i}", f"192.0.2.{i}") for i in (1, 2)]
    body = {
        "peer_node_id": agents[1]["node_id"],
        "local_interface_name": "wg1", "peer_interface_name": "wg2",
        "local_tunnel_ips": ["10.42.0.1/32"], "peer_tunnel_ips": ["10.42.0.2/32"],
        "local_listen_port": 51001, "peer_listen_port": 51002,
        "local_endpoint_host": "192.0.2.1", "peer_endpoint_host": "192.0.2.2",
        "local_endpoint_port": 61001, "peer_endpoint_port": 61002,
        "udp2raw": {
            "enabled": True, "server_side": "peer", "password": "service-secret",
            "server_listen_port": 23002, "client_listen_port": 12312,
        },
    }
    result = browser.post("/api/nodes/1/wireguard/managed-links", json=body).raise_for_status()
    assert "service-secret" not in result.text and "one-private" not in result.text
    left, right = [f"/api/wireguard/configs/{result.json()[key]['id']}/managed-link"
                   for key in ("local_interface", "peer_interface")]
    view = browser.get(right).raise_for_status()
    assert "service-secret" not in view.text
    assert view.json()["middleware"]["server_side"] == "local"
    assert view.json()["middleware"]["has_password"] is True
    assert view.json()["local_endpoint_port"] == 61002
    browser.post(f"{left}/stop").raise_for_status()
    assert browser.post(f"{right}/start").status_code == 409

    def finish(agent, kind):
        tasks = browser.post("/api/agent/tasks/poll", json=agent).raise_for_status().json()["tasks"]
        assert [task["type"] for task in tasks] == [kind]
        task = tasks[0]
        browser.post(f"/api/agent/tasks/{task['id']}/result", json={
            "node_id": agent["node_id"], "token": agent["token"], "status": "succeeded", "result": {},
        }).raise_for_status()
        return task["payload"]

    for agent in agents:
        # 首次部署从未被领取。即使节点恰好已有同名设备，也无权停止它。
        finish(agent, "middleware.udp2raw.stop")
    browser.post(f"{right}/start").raise_for_status()
    for agent, role in zip(agents, ("client", "server"), strict=True):
        finish(agent, "middleware.install")
        middleware = finish(agent, "middleware.udp2raw.apply")
        assert middleware["mode"] == role and middleware["password"] == "service-secret"
        finish(agent, "wireguard.apply_config")
    view = browser.get(left).raise_for_status()
    assert all(view.json()[key]["runtime_status"] == "running" for key in ("local_interface", "peer_interface"))
    assert "service-secret" not in view.text

    # 已部署实例仍要依次停接口和中间层，反向启动时不重复安装。
    browser.post(f"{right}/stop").raise_for_status()
    for index, agent in enumerate(agents, 1):
        assert finish(agent, "wireguard.stop_interface")["interface_name"] == f"wg{index}"
        finish(agent, "middleware.udp2raw.stop")
    browser.post(f"{left}/start").raise_for_status()
    for agent, role in zip(agents, ("client", "server"), strict=True):
        assert finish(agent, "middleware.udp2raw.start")["mode"] == role
        finish(agent, "wireguard.start_interface")
    view = browser.get(right).raise_for_status()
    assert all(view.json()[key]["runtime_status"] == "running" for key in ("local_interface", "peer_interface"))
