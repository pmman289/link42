"""覆盖导入、编辑、确认和任务派发之间的 WireGuard 配置边界。"""

from datetime import UTC, datetime

from fastapi import HTTPException
from pydantic import ValidationError
import pytest
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session

from link42_api import main, models, schemas
from link42_api.database import Base
from link42_api.wireguard_service import render_interface_config


@pytest.fixture
def db():
    """与生产环境一样禁用自动刷新并启用 SQLite 外键。"""

    engine = create_engine("sqlite://")
    with engine.connect() as connection:
        connection.exec_driver_sql("PRAGMA foreign_keys = ON")
    Base.metadata.create_all(engine)
    with Session(engine, autoflush=False) as session:
        yield session
    engine.dispose()


@pytest.fixture
def interface(db):
    """构造一份有已部署基线的手动点对点配置。"""

    node = models.Node(
        name="node", status="online", last_seen_at=datetime.now(UTC).replace(tzinfo=None),
        agent_token_hash="unused",
    )
    item = models.WireGuardInterface(
        node=node, name="wg0", private_key_value="old-private", mtu=1420,
        tunnel_ips=["10.0.0.1/32"],
        peers=[models.WireGuardPeer(
            public_key="peer", preshared_key_value="old-psk", allowed_ips=["10.0.0.2/32"],
        )],
    )
    db.add(item)
    db.flush()
    item.deployed_config = render_interface_config(item)
    db.commit()
    return item


def task_count(db):
    """统计实际生成的任务。"""

    return db.scalar(select(func.count(models.AgentTask.id)))


def test_clear_keys_persists_across_another_save_and_plan(db, interface):
    """清除密钥后不能再从已部署配置中恢复，空输入保持用户上次选择。"""

    main.update_interface(interface.id, schemas.InterfaceUpdate(name="wg0", clear_private_key=True), db)
    main.set_unique_peer(interface.id, schemas.PeerCreate(public_key="peer", clear_preshared_key=True), db)
    main.update_interface(interface.id, schemas.InterfaceUpdate(name="wg0"), db)
    main.set_unique_peer(interface.id, schemas.PeerCreate(public_key="peer"), db)
    plan = main.plan_apply(interface.id, db)
    config = plan.payload["task_payload"]["config"]
    assert "PrivateKey" not in config
    assert "PresharedKey" not in config
    assert "PrivateKey = old-private" in interface.deployed_config
    assert "PresharedKey = old-psk" in interface.deployed_config

    main.update_interface(interface.id, schemas.InterfaceUpdate(name="wg0", private_key="new-private"), db)
    main.set_unique_peer(interface.id, schemas.PeerCreate(public_key="peer", preshared_key="new-psk"), db)
    assert "PrivateKey = new-private" in render_interface_config(interface)
    assert "PresharedKey = new-psk" in render_interface_config(interface)


def test_legacy_import_inherits_only_matching_peer_key(db, interface):
    """兼容旧导入记录的空密钥列，并避免把旧对端的预共享密钥交给新对端。"""

    interface.source = "imported"
    interface.private_key_value = None
    interface.peers[0].preshared_key_value = None
    db.commit()
    assert "PrivateKey = old-private" in render_interface_config(interface)
    assert "PresharedKey = old-psk" in render_interface_config(interface)
    interface.peers[0].public_key = "another-peer"
    assert "PresharedKey" not in render_interface_config(interface)


@pytest.mark.parametrize("change", ["interface", "peer", "deleted-peer", "deployed", "identity"])
def test_stale_plan_does_not_deploy(db, interface, change):
    """确认时检查被审阅的目标、配置和差异基线。"""

    interface.mtu = 1350
    db.commit()
    plan = main.plan_apply(interface.id, db)
    if change == "interface":
        interface.mtu = 1360
    elif change == "peer":
        interface.peers[0].allowed_ips = ["10.0.0.3/32"]
    elif change == "deleted-peer":
        db.delete(interface.peers[0])
    elif change == "deployed":
        interface.deployed_config += "# refreshed\n"
    else:
        interface.extras = {"config_instance": "different-instance"}
    db.commit()

    with pytest.raises(HTTPException) as caught:
        main.confirm_change_plan(plan.id, db)
    assert caught.value.status_code == 409
    assert plan.status == "draft"
    assert task_count(db) == 0


def test_two_plan_drafts_create_only_one_active_deployment(db, interface):
    """不同标签页生成的草稿也要互斥，防止同时部署。"""

    interface.mtu = 1300
    db.commit()
    first = main.plan_apply(interface.id, db)
    second = main.plan_apply(interface.id, db)
    main.confirm_change_plan(first.id, db)
    with pytest.raises(HTTPException) as caught:
        main.confirm_change_plan(second.id, db)
    assert caught.value.status_code == 409
    assert task_count(db) == 1


@pytest.mark.parametrize("operation", ["edit", "put-peer", "delete-peer", "start", "stop", "apply", "delete"])
@pytest.mark.parametrize("kind", ["managed-node", "imported"])
def test_single_config_endpoints_respect_ownership(db, interface, kind, operation):
    """观察记录只允许删除面板记录，受管双端不能被单端操作破坏。"""

    interface.source = kind
    interface.managed = kind == "managed-node"
    if operation == "stop":
        interface.runtime_status = "running"
    db.commit()
    if kind == "imported" and operation == "delete":
        main.delete_interface(interface.id, db, delete_node_config=True)
        assert task_count(db) == 0
        return
    actions = {
        "edit": lambda: main.update_interface(interface.id, schemas.InterfaceUpdate(name="renamed"), db),
        "put-peer": lambda: main.put_config_peer(interface.id, schemas.PeerCreate(public_key="changed"), db),
        "delete-peer": lambda: main.delete_config_peer(interface.id, db),
        "start": lambda: main.start_interface(interface.id, db),
        "stop": lambda: main.stop_interface(interface.id, db),
        "apply": lambda: main.plan_apply(interface.id, db),
        "delete": lambda: main.delete_interface(interface.id, db, delete_node_config=True),
    }
    with pytest.raises(HTTPException) as caught:
        actions[operation]()
    assert caught.value.status_code in {400, 409}
    assert interface.name == "wg0"
    assert interface.peers[0].public_key == "peer"
    assert task_count(db) == 0


def test_import_cannot_reuse_gre_name(db, interface):
    """导入文件也要遵守同一节点的跨协议接口名约束。"""

    endpoint = models.ConnectionEndpoint(
        connection=models.Connection(protocol_type="gre", name="gre"), role="local",
        node_id=interface.node_id, interface_name="gre0",
    )
    candidate = models.ImportCandidate(
        node_id=interface.node_id, path="/wg/gre0.conf", interface_name="gre0", parsed={"name": "gre0"},
    )
    db.add_all([endpoint, candidate])
    db.commit()
    with pytest.raises(HTTPException) as caught:
        main.import_candidate(interface.node_id, schemas.ImportRequest(candidate_id=candidate.id), db)
    assert caught.value.status_code == 409
    assert not candidate.imported


def test_create_manual_config_with_optional_peer_is_atomic(db, interface):
    """接口和对端同一事务提交，写对端失败不能留下空接口。"""

    payload = schemas.InterfaceCreate(
        name="wg1", private_key="private", interface_custom_config="# note\nPostUp = true",
        peer={
            "public_key": "public", "preshared_key": "secret", "endpoint_host": "example.org",
            "endpoint_port": 51820, "allowed_ips": ["10.10.0.2/32"],
            "peer_custom_config": "PersistentKeepalive = 24",
        },
    )
    db.connection().exec_driver_sql(
        "CREATE TRIGGER refuse_peer BEFORE INSERT ON wg_peers BEGIN SELECT RAISE(ABORT, 'conflict'); END"
    )
    with pytest.raises(HTTPException) as conflict:
        main.create_interface(interface.node_id, payload, db)
    assert conflict.value.status_code == 409
    assert db.scalar(select(func.count(models.WireGuardInterface.id))) == 1
    db.connection().exec_driver_sql("DROP TRIGGER refuse_peer")
    saved = main.create_interface(interface.node_id, payload, db)
    assert len(saved.peers) == 1
    assert saved.peers[0].preshared_key_value == "secret"
    text = render_interface_config(saved)
    assert "Endpoint = example.org:51820" in text and "AllowedIPs = 10.10.0.2/32" in text
    assert "PersistentKeepalive = 24" in text and "PostUp = true" in text
    assert task_count(db) == 0


def test_patch_does_not_erase_omitted_fields(db, interface):
    """仅修改部分表单字段时保留导入的 DNS、地址、路由表和高级配置。"""

    interface.dns = ["10.0.0.2", "example.org"]
    interface.table_name = "off"
    interface.mtu = 1380
    interface.extras = {"custom_config": "PreUp = true"}
    db.commit()
    item = main.update_interface(interface.id, schemas.InterfaceUpdate(name="wg0", listen_port=50000), db)
    assert item.dns == ["10.0.0.2", "example.org"] and item.tunnel_ips == ["10.0.0.1/32"]
    assert item.table_name == "off" and item.mtu == 1380 and item.listen_port == 50000
    assert item.interface_custom_config == "PreUp = true"
    item = main.update_interface(interface.id, schemas.InterfaceUpdate(name="wg0", dns=[], mtu=None), db)
    assert item.dns == [] and item.mtu is None


def test_patch_validates_effective_ipv6_mtu(db, interface):
    interface.tunnel_ips = ["fd00::1/128"]
    db.commit()
    with pytest.raises(HTTPException, match="IPv6"):
        main.update_interface(interface.id, schemas.InterfaceUpdate(name="wg0", mtu=1200), db)


@pytest.mark.parametrize("values", [
    {"mtu": 575}, {"mtu": 9001}, {"table_name": "off\n[Peer]"},
    {"dns": ["example.org\rDNS = 10.0.0.1"]}, {"interface_custom_config": "PostUp=true\n [Peer]"},
    {"interface_custom_config": " pRIvateKey = foo"}, {"interface_custom_config": "a\x00b"},
    {"peer": {"public_key": "key", "endpoint_host": "example.org"}},
    {"peer": {"public_key": "key", "endpoint_port": 443}},
    {"peer": {"public_key": "key", "peer_custom_config": "PresharedKey = foo"}},
])
def test_manual_config_rejects_invalid_options(values):
    with pytest.raises(ValidationError):
        schemas.InterfaceCreate(name="wg0", **values)


@pytest.mark.parametrize("schema", [schemas.ManagedLinkCreate, schemas.ManagedLinkUpdate])
def test_managed_config_options_use_same_validation(schema):
    base = dict(
        local_interface_name="wg0", peer_interface_name="wg1", peer_node_id=1,
        local_tunnel_ips=["10.0.0.1/32"], peer_tunnel_ips=["10.0.0.2/32"],
    )
    assert schema(**base, local_peer_custom_config="# [Peer]").mtu == 1420
    for values in ({"mtu": -1}, {"table_name": "off\n[Interface]"}, {"peer_peer_custom_config": "[Peer]"}):
        with pytest.raises(ValidationError):
            schema(**base, **values)


def test_manual_rename_reserves_old_name_until_deployment_or_undo(db, interface):
    main.update_interface(interface.id, schemas.InterfaceUpdate(name="wg1"), db)
    main.update_interface(interface.id, schemas.InterfaceUpdate(name="wg2"), db)
    assert interface.extras["previous_interface_name"] == "wg0"
    with pytest.raises(HTTPException, match="pending rename"):
        main.create_interface(1, schemas.InterfaceCreate(name="wg0"), db)
    db.rollback()
    main.update_interface(interface.id, schemas.InterfaceUpdate(name="wg0"), db)
    assert "previous_interface_name" not in interface.extras
    assert main.create_interface(1, schemas.InterfaceCreate(name="wg2"), db).name == "wg2"


def test_undeployed_draft_rename_never_deletes_an_unrelated_file(db, interface):
    draft = main.create_interface(1, schemas.InterfaceCreate(name="draft"), db)
    main.update_interface(draft.id, schemas.InterfaceUpdate(name="next"), db)
    assert "previous_interface_name" not in draft.extras
    assert main.create_interface(1, schemas.InterfaceCreate(name="draft"), db).name == "draft"


@pytest.mark.parametrize("operation", ["refresh_deployed_config", "refresh_interface_status", "stop_interface", "delete"])
def test_pending_rename_operates_on_deployed_file(db, interface, operation):
    if operation == "stop_interface":
        interface.runtime_status = "running"
        db.commit()
    main.update_interface(interface.id, schemas.InterfaceUpdate(name="wg1"), db)
    if operation == "delete":
        main.delete_interface(interface.id, db, delete_node_config=True)
    else:
        getattr(main, operation)(interface.id, db)
    task = db.scalars(select(models.AgentTask)).one()
    assert task.payload["interface_name"] == "wg0"


def test_rename_during_confirmed_manual_deployment_is_rejected(db, interface):
    main.update_interface(interface.id, schemas.InterfaceUpdate(name=interface.name, mtu=1340), db)
    plan = main.plan_apply(interface.id, db)
    main.confirm_change_plan(plan.id, db)
    with pytest.raises(HTTPException, match="deployment is already active"):
        main.update_interface(interface.id, schemas.InterfaceUpdate(name="late"), db)
    assert interface.name == "wg0"
