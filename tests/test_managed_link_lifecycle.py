"""双端连接的编辑视角、服务生命周期和按节点串行的部署依赖。"""

from datetime import UTC, datetime

from fastapi import HTTPException
import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from link42_api import main, models, schemas
from link42_api.database import Base
from link42_api.task_identity import config_identity
from link42_api.task_lifecycle import apply_task_outcome, is_task_ready_for_poll
from link42_common.version import AGENT_VERSION


@pytest.fixture
def db(monkeypatch):
    """使用独立 SQLite 和测试密钥，不调用节点命令。"""

    engine = create_engine("sqlite://")
    with engine.connect() as connection:
        connection.exec_driver_sql("PRAGMA foreign_keys = ON")
    Base.metadata.create_all(engine)
    keys = iter([("key-a", "public-a"), ("key-b", "public-b")])
    monkeypatch.setattr("link42_api.routes.managed_links.generate_wireguard_keypair", lambda: next(keys))
    monkeypatch.setattr("link42_api.routes.managed_links.generate_preshared_key", lambda: "psk")
    with Session(engine, autoflush=False) as session:
        for index in (1, 2):
            session.add(models.Node(
                id=index, name=f"node-{index}", status="online", agent_token_hash="unused",
                agent_capabilities=[
                    "wireguard", "service:systemd", "middleware", "middleware.install",
                    "middleware.udp2raw", "middleware.mimic",
                ],
                agent_version=AGENT_VERSION, last_seen_at=datetime.now(UTC).replace(tzinfo=None),
                endpoint_ips=[f"192.0.2.{index}"],
                agent_platform={"os": "linux", "kernel_version": "6.6.5", "service_manager": "systemd"},
            ))
        session.commit()
        yield session
    engine.dispose()


def options(plugin=None, *, reverse=False, password=None):
    local, peer = (2, 1) if reverse else (1, 2)
    settings = {
        "local_interface_name": f"wg{local}", "peer_interface_name": f"wg{peer}",
        "local_tunnel_ips": [f"10.0.0.{local}/32"], "peer_tunnel_ips": [f"10.0.0.{peer}/32"],
        "local_listen_port": 51000 + local, "peer_listen_port": 51000 + peer,
        "local_endpoint_host": f"198.51.100.{local}", "peer_endpoint_host": f"198.51.100.{peer}",
        "local_endpoint_port": 61000 + local, "peer_endpoint_port": 61000 + peer,
    }
    if plugin == "udp2raw":
        settings["udp2raw"] = schemas.Udp2RawMiddlewareConfig(
            enabled=True, server_side="local" if reverse else "peer", server_listen_port=23002,
            client_listen_port=12312, server_connect_host="203.0.113.42", password=password,
        )
    if plugin == "mimic":
        settings["mimic"] = schemas.MimicMiddlewareConfig(
            enabled=True, local_bind_interface=f"eth{local}", peer_bind_interface=f"eth{peer}",
        )
    return settings


def create(db, plugin=None):
    result = main.create_managed_link(
        1, schemas.ManagedLinkCreate(peer_node_id=2, **options(plugin, password="known-secret")), db,
    )
    return result.local_interface.id, result.peer_interface.id


def queue(db, node_id=1):
    return {task.type: task for task in db.scalars(
        select(models.AgentTask).where(models.AgentTask.node_id == node_id).order_by(models.AgentTask.id)
    )}


def complete(db):
    for task in db.scalars(select(models.AgentTask).where(models.AgentTask.status == "pending").order_by(models.AgentTask.id)):
        task.status = "succeeded"
        db.flush()
        apply_task_outcome(db, task)
    db.commit()


@pytest.mark.parametrize("plugin", ["udp2raw", "mimic"])
def test_reversed_view_and_resave_preserve_physical_roles_and_endpoints(db, plugin):
    left, right = create(db, plugin)
    view = schemas.ManagedLinkRead.model_validate(main.get_managed_link(right, db))
    assert view.local_interface.id == right
    assert view.local_endpoint_host == "198.51.100.2" and view.local_endpoint_port == 61002
    assert view.peer_endpoint_host == "198.51.100.1" and view.peer_endpoint_port == 61001
    if plugin == "udp2raw":
        assert view.middleware["server_side"] == "local"
        assert view.middleware["has_password"] is True
        assert "known-secret" not in view.model_dump_json()
        assert view.local_peer.endpoint_host is None
        assert view.peer_peer.endpoint_host == "127.0.0.1"
    else:
        assert view.middleware["local_bind_interface"] == "eth2"
        assert view.middleware["peer_bind_interface"] == "eth1"
    main.update_managed_link(right, schemas.ManagedLinkUpdate(**options(plugin, reverse=True)), db)
    assert not any(t.endswith(".delete") for t in queue(db))
    original = main.get_managed_link(left, db)
    if plugin == "udp2raw":
        assert original["middleware"]["server_side"] == "peer"
        for node in [1, 2]:
            task = queue(db, node)["middleware.udp2raw.apply"]
            assert task.payload["password"] == "known-secret"
            assert task.payload["mode"] == ("client" if node == 1 else "server")
    else:
        assert original["middleware"]["local_bind_interface"] == "eth1"


@pytest.mark.parametrize("plugin", ["udp2raw", "mimic"])
def test_legacy_same_orientation_recovered_from_deployment(db, plugin):
    left, right = create(db, plugin)
    a, b = [db.get(models.WireGuardInterface, item) for item in (left, right)]
    for item in (a, b):
        item.extras = {"config_instance": item.extras["config_instance"], "middleware": a.extras["middleware"]}
    db.commit()
    reversed_view = main.get_managed_link(right, db)
    if plugin == "udp2raw":
        assert reversed_view["middleware"]["server_side"] == "local"
        assert reversed_view["local_endpoint_host"] == "203.0.113.42"
        assert reversed_view["peer_endpoint_host"] is None
    else:
        assert reversed_view["middleware"]["local_bind_interface"] == "eth2"
    complete(db)
    main.stop_managed_link(right, db)
    for node in [1, 2]:
        stop = queue(db, node)[f"middleware.{plugin}.stop"]
        if plugin == "udp2raw":
            assert stop.payload["mode"] == ("client" if node == 1 else "server")
        else:
            assert stop.payload["bind_interface"] == f"eth{node}"


def test_install_apply_and_wireguard_are_ordered_per_node(db):
    left, _ = create(db, "udp2raw")
    tasks = queue(db)
    install, middleware, wg = [tasks[k] for k in ("middleware.install", "middleware.udp2raw.apply", "wireguard.apply_config")]
    now = datetime.now(UTC).replace(tzinfo=None)
    assert middleware.payload["depends_on_task_id"] == install.id
    assert wg.payload["depends_on_task_id"] == middleware.id
    assert not is_task_ready_for_poll(db, middleware, now)
    assert not is_task_ready_for_poll(db, wg, now)
    install.status = "failed"
    db.flush()
    assert not is_task_ready_for_poll(db, middleware, now)
    assert not is_task_ready_for_poll(db, wg, now)
    assert middleware.status == wg.status == "failed"
    assert db.get(models.WireGuardInterface, left).runtime_status == "failed"
    assert all(task.status == "pending" for task in queue(db, 2).values())


def test_mimic_pending_refresh_and_running_followup(db):
    left, _ = create(db, "mimic")
    task = queue(db)["middleware.mimic.apply"]
    settings = options("mimic")
    settings["mimic"].padding = 8
    main.update_managed_link(left, schemas.ManagedLinkUpdate(**settings), db)
    assert task.payload["padding"] == 8
    assert "middleware.mimic.delete" not in queue(db)
    task.status = "running"
    task.started_at = datetime.now(UTC).replace(tzinfo=None)
    db.commit()
    settings["mimic"].padding = 5
    main.update_managed_link(left, schemas.ManagedLinkUpdate(**settings), db)
    latest = queue(db)["middleware.mimic.apply"]
    assert latest.id != task.id and latest.payload["padding"] == 5
    assert latest.payload["depends_on_task_id"] == task.id
    assert task.payload["padding"] == 8
    assert queue(db)["wireguard.apply_config"].payload["depends_on_task_id"] == latest.id


@pytest.mark.parametrize("plugin", ["mimic", "udp2raw"])
def test_disable_cancels_obsolete_apply_and_waits_for_cleanup(db, plugin):
    left, _ = create(db, plugin)
    main.update_managed_link(left, schemas.ManagedLinkUpdate(**options()), db)
    for node in (1, 2):
        tasks = queue(db, node)
        assert tasks[f"middleware.{plugin}.apply"].status == "cancelled"
        stop, delete = tasks[f"middleware.{plugin}.stop"], tasks[f"middleware.{plugin}.delete"]
        assert delete.payload["depends_on_task_id"] == stop.id
        assert tasks["wireguard.apply_config"].payload["depends_on_task_id"] == delete.id
        if plugin == "udp2raw":
            assert tasks["middleware.install"].status == "cancelled"


def test_change_roles_preserves_cleanups_and_password_rotation(db):
    left, _ = create(db, "udp2raw")
    complete(db)
    settings = options("udp2raw", password="rotated")
    settings["udp2raw"].server_side = "local"
    main.update_managed_link(left, schemas.ManagedLinkUpdate(**settings), db)
    tasks = queue(db)
    assert tasks["middleware.udp2raw.stop"].payload["mode"] == "client"
    assert tasks["middleware.udp2raw.apply"].payload["mode"] == "server"
    assert tasks["middleware.udp2raw.apply"].payload["password"] == "rotated"
    assert tasks["middleware.install"].payload["depends_on_task_id"] == tasks["middleware.udp2raw.delete"].id
    assert tasks["middleware.udp2raw.apply"].payload["depends_on_task_id"] == tasks["middleware.install"].id
    assert tasks["wireguard.apply_config"].payload["depends_on_task_id"] == tasks["middleware.udp2raw.apply"].id


def test_stop_and_delete_cannot_leave_pending_middleware_deployments(db):
    left, _ = create(db, "udp2raw")
    main.stop_managed_link(left, db)
    for node in (1, 2):
        tasks = queue(db, node)
        for name in ("wireguard.apply_config", "middleware.install", "middleware.udp2raw.apply"):
            assert tasks[name].status == "cancelled"


def test_delete_rejects_active_deploy_even_if_status_was_overwritten(db):
    left, _ = create(db, "mimic")
    complete(db)
    for item in db.scalars(select(models.WireGuardInterface)):
        item.runtime_status = "stopped"
    task = queue(db)["middleware.mimic.apply"]
    task.status = "running"
    task.started_at = datetime.now(UTC).replace(tzinfo=None)
    db.commit()
    with pytest.raises(HTTPException) as blocked:
        main.delete_managed_link(left, db)
    assert blocked.value.status_code == 409
    assert db.get(models.WireGuardInterface, left) is not None


def test_cancel_respects_configuration_instance(db):
    left, _ = create(db)
    old = models.AgentTask(
        node_id=1, type="wireguard.apply_config", status="pending",
        payload={"interface_id": left, "config_identity": f"wg:{left}:earlier"},
    )
    db.add(old)
    db.commit()
    item = db.get(models.WireGuardInterface, left)
    assert config_identity(item) != old.payload["config_identity"]
    assert main.cancel_pending_interface_deployment_tasks(db, item) == 1
    assert old.status == "pending"


def test_new_middleware_instance_is_independent_of_reused_ids(db, monkeypatch):
    left, right = create(db, "udp2raw")
    original = queue(db)["middleware.udp2raw.apply"].payload["instance"]
    assert queue(db, 2)["middleware.udp2raw.apply"].payload["instance"] == original
    complete(db)
    for item in db.scalars(select(models.WireGuardInterface)):
        item.runtime_status = "stopped"
    db.commit()
    main.delete_managed_link(left, db)
    monkeypatch.setattr("link42_api.routes.managed_links.generate_wireguard_keypair", lambda: ("fresh", "fresh-public"))
    assert create(db, "udp2raw") == (left, right)
    current = queue(db)["middleware.udp2raw.apply"].payload["instance"]
    assert current != original
    assert queue(db, 2)["middleware.udp2raw.apply"].payload["instance"] == current


def test_legacy_instance_name_survives_edit_without_new_instance_marker(db):
    left, right = create(db, "mimic")
    complete(db)
    for item in db.scalars(select(models.WireGuardInterface)):
        item.extras = {k: v for k, v in item.extras.items() if k != "middleware_instance"}
    db.commit()
    main.update_managed_link(left, schemas.ManagedLinkUpdate(**options("mimic")), db)
    for node in (1, 2):
        assert queue(db, node)["middleware.mimic.apply"].payload["instance"] == f"link42-{left}-{right}"


def test_udp2raw_accepts_explicit_server_when_direct_endpoints_are_absent(db):
    opts = {**options("udp2raw"), "peer_endpoint_host": None, "local_endpoint_host": None}
    main.create_managed_link(1, schemas.ManagedLinkCreate(peer_node_id=2, **opts), db)
    assert queue(db)["middleware.udp2raw.apply"].payload["remote_host"] == "203.0.113.42"
    with pytest.raises(HTTPException, match="at least one endpoint"):
        main.update_managed_link(1, schemas.ManagedLinkUpdate(**{**opts, "udp2raw": None}), db)


def finish_stop(db):
    for task in db.scalars(select(models.AgentTask).where(models.AgentTask.status == "pending")):
        assert ".stop" in task.type
        task.status = "succeeded"
    for item in db.scalars(select(models.WireGuardInterface)):
        item.runtime_status = "stopped"
    db.commit()


@pytest.mark.parametrize("plugin", [None, "udp2raw", "mimic"])
def test_start_after_interrupted_initial_deployment_restores_snapshot(db, plugin):
    """刚创建还未下发就停止的链路，启动时不能假定节点已经有配置文件。"""

    left, right = create(db, plugin)
    expected = queue(db)["wireguard.apply_config"].payload["config"]
    main.stop_managed_link(left, db)
    finish_stop(db)
    main.start_managed_link(right, db)
    tasks = queue(db)
    apply = tasks["wireguard.apply_config"]
    assert apply.status == "pending" and apply.payload["config"] == expected
    assert "wireguard.start_interface" not in tasks
    assert db.get(models.WireGuardInterface, left).runtime_status == "starting"
    if plugin:
        middleware = tasks[f"middleware.{plugin}.apply"]
        assert middleware.status == "pending"
        assert apply.payload["depends_on_task_id"] == middleware.id
        if plugin == "udp2raw":
            assert middleware.payload["mode"] == "client"
            assert middleware.payload["password"] == "known-secret"
            assert middleware.payload["depends_on_task_id"] == tasks["middleware.install"].id
        else:
            assert middleware.payload["bind_interface"] == "eth1"
            assert middleware.payload["peer_port"] == 61002


def test_normal_restart_never_redeploys_the_successful_side(db):
    left, _ = create(db, "mimic")
    for task in queue(db, 1).values():
        task.status = "succeeded"
        db.flush()
        apply_task_outcome(db, task)
    successful = db.get(models.WireGuardInterface, left)
    assert successful.runtime_status == "running" and successful.extras["node_config_owned"] is True
    db.commit()
    main.stop_managed_link(left, db)
    finish_stop(db)
    main.start_managed_link(left, db)
    tasks = queue(db, 1)
    assert tasks["wireguard.apply_config"].status == "succeeded"
    assert tasks["wireguard.start_interface"].payload["depends_on_task_id"] == tasks["middleware.mimic.start"].id
    assert queue(db, 2)["wireguard.apply_config"].status == "pending"


def test_edit_cannot_overtake_requested_stop(db):
    left, _ = create(db)
    complete(db)
    main.update_managed_link(left, schemas.ManagedLinkUpdate(**options()), db)
    assert queue(db)["wireguard.apply_config"].status == "pending"
    main.stop_managed_link(left, db)
    with pytest.raises(HTTPException) as busy:
        main.update_managed_link(left, schemas.ManagedLinkUpdate(**options()), db)
    assert busy.value.status_code == 409
    db.rollback()
    assert queue(db)["wireguard.apply_config"].status == "cancelled"


def test_mixed_version_rename_selects_recoverable_action_per_node(db):
    from link42_common.connection_types import WIREGUARD_SAFE_RENAME

    left, right = create(db)
    complete(db)
    for item in db.scalars(select(models.WireGuardInterface)):
        item.deployed_config = queue(db, item.node_id)["wireguard.apply_config"].payload["config"]
    new_node = db.get(models.Node, 1)
    new_node.agent_capabilities = [*new_node.agent_capabilities, WIREGUARD_SAFE_RENAME]
    db.commit()
    settings = {**options(), "local_interface_name": "new1", "peer_interface_name": "new2"}
    main.update_managed_link(left, schemas.ManagedLinkUpdate(**settings), db)
    for node_id, target in ((1, left), (2, right)):
        tasks = list(db.scalars(select(models.AgentTask).where(
            models.AgentTask.node_id == node_id, models.AgentTask.status == "pending",
        ).order_by(models.AgentTask.id)))
        apply = next(task for task in tasks if task.type == "wireguard.apply_config")
        assert apply.payload["previous_interface_name"] == f"wg{node_id}"
        assert apply.payload["interface_id"] == target
        cleanup = [task for task in tasks if task.type in ("wireguard.stop_interface", "wireguard.delete_config")]
        if node_id == 1:
            assert apply.payload["rename_with_rollback"] is True
            assert not cleanup
        else:
            assert len(cleanup) == 2
            assert apply.payload["depends_on_task_id"] == cleanup[-1].id
            assert "rename_with_rollback" not in apply.payload
