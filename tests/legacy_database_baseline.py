"""跨版本测试的旧端。按 docs/database-compatibility.md 分进程运行。"""

from __future__ import annotations

import base64
from contextlib import closing, contextmanager
from datetime import datetime, timedelta
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import secrets
import socket
import sqlite3
import stat
import sys
from tempfile import TemporaryDirectory

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from fastapi import HTTPException, Request, Response
import pytest
from sqlalchemy import select


ORIGINAL = "240c45025391ada38aaae4a2291eaa90970cef54"
VERSION = "0.6.34"
ROOT = Path(__file__).resolve().parents[1]
PACKAGES = ("apps/api/link42_api", "packages/link42_common", "packages/link42_wireguard")
# 对原提交这三个目录的 .py 文件按相对路径排序，再对 sha256sum 清单取摘要。
SOURCE_DIGEST = "bd4082147ebd3b5932798dac4a18523c9735e5cf288b1b31d6ff2cfa3eb435e5"
SIGNATURE = f"link42-pytest-{ORIGINAL}\n".encode()


def _old_source() -> Path:
    source = Path(os.environ["LEGACY_CHECKOUT"]).resolve(strict=True)
    assert source != ROOT
    digest = sha256()
    for file in sorted(p for name in PACKAGES for p in (source / name).rglob("*.py")):
        assert file.resolve() == file
        digest.update(f"{sha256(file.read_bytes()).hexdigest()}  {file.relative_to(source)}\n".encode())
    assert digest.hexdigest() == SOURCE_DIGEST, "旧版 Python 源码与 240c450 不符"
    return source


def _case_directory() -> Path:
    case = Path(os.environ["LEGACY_CASE"])
    if not re.fullmatch(r"/tmp/link42-legacy-[a-zA-Z0-9]{12}", str(case)):
        pytest.fail("请用 mktemp 新建专用测试目录")
    info = case.lstat()
    if (case.resolve() != case or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700):
        pytest.fail("测试目录必须为当前用户独占的 0700 普通目录")
    return case


def write_private(path: Path, data: bytes) -> None:
    with path.open("xb") as output:
        os.fchmod(output.fileno(), 0o600)
        output.write(data)


def _read_private(path: Path) -> bytes:
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > 8 * 1024 * 1024):
        pytest.fail("测试文件不符合临时夹具约束")
    return path.read_bytes()


def _isolate(tmp_path, source, monkeypatch):
    """在应用包加载之前隔离目录、网络、配置和 Python 缓存。"""

    def reject(*_args, **_kwargs):
        pytest.fail("数据库验证禁止网络活动")

    monkeypatch.setattr(socket.socket, "bind", reject)
    monkeypatch.setattr(socket.socket, "connect", reject)
    monkeypatch.setattr(socket, "getaddrinfo", reject)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "dont_write_bytecode", True)
    monkeypatch.setattr(sys, "pycache_prefix", str(tmp_path / "cache"))
    monkeypatch.syspath_prepend(str(source / "apps/api"))
    monkeypatch.syspath_prepend(str(source / "packages"))
    path = tmp_path / "upgrade.sqlite"
    key = tmp_path / "private/master.key"
    key.parent.mkdir(mode=0o700)
    # 旧版同时使用 os.getenv 和 Settings，禁止读取工作区 .env 或继承任何部署参数。
    monkeypatch.setattr(os, "environ", {
        "LINK42_DATABASE_URL": f"sqlite:///{path}",
        "LINK42_CONFIG_DIR": str(key.parent),
        "LINK42_MASTER_KEY_FILE": str(key),
        "LINK42_AGENT_RELEASE_DIR": str(tmp_path / "releases"),
        "LINK42_LOG_LEVEL": "ERROR",
    })
    return path, key


@contextmanager
def isolated_database(tmp_path, monkeypatch, *, legacy):
    """只允许一次导入，避免同一解释器的全局引擎、配置和密钥缓存跨版本串用。"""

    case = _case_directory()
    source = _old_source() if legacy else ROOT
    if any(Path(p).name in sys.modules for p in PACKAGES):
        pytest.fail("兼容性测试必须单独启动 pytest 进程")
    with TemporaryDirectory(dir=tmp_path) as work, monkeypatch.context() as guard:
        path, key = _isolate(Path(work), source, guard)
        from link42_api import database, main, secret_store

        for package in PACKAGES:
            actual = Path(sys.modules[Path(package).name].__file__).resolve()
            assert actual == source / package / "__init__.py"
        if legacy:
            assert main.CONTROLLER_VERSION == VERSION
        else:
            assert tuple(map(int, main.CONTROLLER_VERSION.split("."))) >= (0, 7, 0)
        assert database.sqlite_database_path() == path and not path.exists()
        assert Path(main.settings.config_dir) == key.parent and secret_store.master_key_path() == key
        try:
            yield case, path, key
        finally:
            database.engine.dispose()
            secret_store.load_master_key.cache_clear()


def pack(case: Path, name: str, path: Path, **payload) -> None:
    """把已关闭的 SQLite 文件及一次性测试凭据作为认证加密的夹具交接。"""

    from link42_api.secret_store import encrypt_json_document

    assert not Path(f"{path}-wal").exists()
    database = base64.b64encode(path.read_bytes()).decode()
    data = encrypt_json_document(dict(payload, case=case.name, name=name, database=database))
    write_private(case / name, SIGNATURE + data.encode())


def unpack(case: Path, name: str, path: Path, key: Path) -> dict:
    from link42_api.secret_store import decrypt_json_document

    data = _read_private(case / name)
    if not data.startswith(SIGNATURE + b"l42enc:v1:"):
        pytest.fail("缺少原版 pytest 夹具标记")
    if not key.exists():
        write_private(key, _read_private(case / "test.key"))
    payload = decrypt_json_document(data[len(SIGNATURE):].decode())
    if payload.pop("case") != case.name or payload.pop("name") != name:
        pytest.fail("夹具不属于本次测试")
    write_private(path, base64.b64decode(payload.pop("database"), validate=True))
    return payload


def _keypair() -> tuple[str, str]:
    """只替代 wg 命令生成的随机密钥，所有模型、序列化和数据库加密仍用原版实现。"""

    key = X25519PrivateKey.generate()
    return (base64.b64encode(key.private_bytes_raw()).decode(),
            base64.b64encode(key.public_key().public_bytes_raw()).decode())


def _bearer(token: str) -> Request:
    return Request({"type": "http", "headers": [(b"authorization", f"Bearer {token}".encode())]})


def _seed_manual_plan(db, agent):
    from link42_api import main, schemas
    from link42_wireguard import parse_wg_quick, parsed_interface_to_dict

    private, public = _keypair()
    interface = main.create_interface(agent["node_id"], schemas.InterfaceCreate(
        name="wg-manual", tunnel_ips=["10.40.0.1/32"], listen_port=51822,
        private_key=private, public_key=public, dns=["192.0.2.53"],
        peer=schemas.PeerCreate(public_key=_keypair()[1], allowed_ips=["10.40.0.2/32"],
                                endpoint_host="2001:db8::42", endpoint_port=51823),
    ), db)
    plan = main.confirm_change_plan(main.plan_apply(interface.id, db).id, db)
    task, = main.agent_poll(schemas.AgentPollRequest(**agent), db).tasks
    assert task.type == "wireguard.apply_config"
    main.agent_task_result(task.id, schemas.AgentTaskResultRequest(
        node_id=agent["node_id"], token=agent["token"], status="succeeded", result={"applied": True},
    ), db)
    assert plan.status == "succeeded" and interface.deployed_config
    parsed = parse_wg_quick(interface.deployed_config, name="wg-scan")
    assert not main.merge_import_scan(db, agent["node_id"], {"candidates": [{
        "path": "wg-scan.conf", "content": interface.deployed_config,
        "parsed": parsed_interface_to_dict(parsed),
    }]})
    db.commit()


def _seed_links(db, agents):
    from link42_api import main, schemas
    from link42_common.time import utc_now

    local, peer = (agent["node_id"] for agent in agents)
    password = secrets.token_urlsafe(24)
    wg = main.create_managed_link(local, schemas.ManagedLinkCreate(
        peer_node_id=peer, local_interface_name="wg-east", peer_interface_name="wg-west",
        local_tunnel_ips=["10.42.0.1/32", "fd42::1/128"], peer_tunnel_ips=["10.42.0.2/32", "fd42::2/128"],
        local_endpoint_host="192.0.2.1", peer_endpoint_host="192.0.2.2",
        local_listen_port=51820, peer_listen_port=51821,
        udp2raw=schemas.Udp2RawMiddlewareConfig(
            enabled=True, server_listen_port=52001, client_listen_port=52002, password=password,
        ),
    ), db)
    gre = main.create_managed_connection(local, schemas.GreManagedConnectionCreate(
        peer_node_id=peer, local_interface_name="gre-east", peer_interface_name="gre-west",
        local_tunnel_ips=["10.43.0.1/30"], peer_tunnel_ips=["10.43.0.2/30"],
        local_outer_ip="192.0.2.1", peer_outer_ip="192.0.2.2", local_routes=["10.44.0.0/16"],
        risk_accepted=True, gre_key="42", ttl=64,
    ), db)
    first = main.upsert_interface_link_monitor(
        wg.local_interface.id, schemas.LinkMonitorCreate(target_host="fd42::2"), db,
    )
    second = main.upsert_connection_endpoint_link_monitor(
        gre.endpoints[0].id, schemas.LinkMonitorCreate(target_host="10.43.0.2"), db,
    )
    now = utc_now()
    main.agent_link_monitor_result(schemas.AgentLinkMonitorResultRequest(
        node_id=local, token=agents[0]["token"], results=[
            dict(monitor_id=first.id, checked_at=now - timedelta(seconds=20), success=True, latency_ms=8.5),
            dict(monitor_id=first.id, checked_at=now - timedelta(seconds=10), success=False, error="timeout"),
            dict(monitor_id=first.id, checked_at=now, success=True, latency_ms=10.5),
            dict(monitor_id=second.id, checked_at=now, success=True, latency_ms=25.0),
        ],
    ), db)
    return password


def _seed(db, key: Path):
    from link42_api import main, schemas
    from link42_common.version import AGENT_PROTOCOL_VERSION, AGENT_VERSION

    first = key.parent / "initial-admin-password"
    initial = dict(line.split("=", 1) for line in first.read_text().splitlines())
    main.login(schemas.LoginRequest(**initial), db)
    user = dict(username="operator", password=secrets.token_urlsafe(32))
    main.update_controller_settings(schemas.ControllerSettingsUpdate(
        controller_url="https://control.example.invalid", site_title="双栈实验网",
        username=user["username"], new_password=user["password"],
    ), db)
    assert not first.exists()
    session = main.login(schemas.LoginRequest(**user), db)
    agents = []
    for i, name in enumerate(("东站", "西站"), 1):
        created = main.create_node(schemas.NodeCreate(
            name=name, endpoint_ips=[f"192.0.2.{i}", f"2001:db8::{i}"], internal_ipv4s=[f"10.41.0.{i}/32"],
        ), db)
        agent = dict(node_id=created.node.id, token=created.agent_token, agent_version=AGENT_VERSION,
                     protocol_version=AGENT_PROTOCOL_VERSION, platform={"service_manager": "systemd"},
                     capabilities=["wireguard", "gre", "middleware.install", "middleware.udp2raw",
                                   "looking_glass.bird.route_lookup"])
        agents.append(agent)
        main.agent_register(schemas.AgentRegisterRequest(**agent, hostname=f"edge-{i}"), db)
        position = schemas.TopologyPositionUpdate(x=100 * i, y=45.5)
        main.update_node_topology_position(created.node.id, position, db)
    node = agents[0]["node_id"]
    ports = schemas.PortInventorySettingUpdate(range_start=50000, range_end=55000)
    main.update_port_inventory_range(node, ports, db)
    main.create_port_inventory_entry(
        node, schemas.PortInventoryEntryCreate(protocol="udp", port=51820, purpose="隧道入口"), db,
    )
    _seed_manual_plan(db, agents[0])
    middleware_password = _seed_links(db, agents)
    token = main.create_looking_glass_token(schemas.IntegrationApiTokenCreate(
        name="测试集成", scopes=["looking_glass.nodes.read", "looking_glass.bird.route"],
    ), db)
    api_key = main.require_looking_glass_api_key(_bearer(token.token), db)
    query = schemas.LookingGlassRouteLookupRequest(ip="2001:db8::42")
    main.submit_looking_glass_bird_route_lookup(main.node_ref(node), query, Response(), api_key, db)
    return dict(
        user=user, web=session.token, agents=agents, integration=token.token, middleware=middleware_password,
    )


def logical_image(path: Path) -> str:
    """只读已关闭且已落盘的库，比较每行和结构，忽略 SQLite 页号、文件头和日志模式。"""

    wal = Path(f"{path}-wal")
    assert not wal.exists() or wal.stat().st_size == 0
    with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro&immutable=1", uri=True)) as raw:
        assert raw.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        assert not raw.execute("PRAGMA foreign_key_check").fetchall()
        return sha256("\n".join(raw.iterdump()).encode()).hexdigest()


def digest(value) -> str:
    return sha256(json.dumps(value, default=datetime.isoformat, sort_keys=True).encode()).hexdigest()


def business_state(db, now: datetime, monkeypatch) -> dict:
    """比较全部旧表解密后的值及业务输出。拓扑和统计使用相同的观测时刻。"""

    from link42_api import main, models, monitoring, wireguard_service

    state = {}
    for name, table in models.Base.metadata.tables.items():
        columns = [c for c in table.columns if (name, c.name) != ("link_monitors", "target_changed_at")]
        query = select(*columns).order_by(*table.primary_key)
        if name == "system_settings":
            query = query.where(table.c.key != "controller_version")
        rows = [dict(row) for row in db.execute(query).mappings()]
        if name == "nodes" and "agent_controller_url" in table.c:
            for row in rows:
                assert row.pop("agent_controller_url") is None, "旧节点必须沿用全局地址"
        if name == "connection_cleanups":
            assert rows == [], "新结构不能将历史任务转为可重试的清理"
            continue
        if name == "agent_upgrade_batches":
            assert rows == [], "迁移不能将历史任务转为批量升级授权"
            continue
        assert rows, f"旧版表 {name} 缺少样本"
        state[name] = [len(rows), digest(rows)]
    assert len(state) == 16
    interfaces = db.scalars(select(models.WireGuardInterface).order_by(models.WireGuardInterface.id))
    configs = [wireguard_service.render_interface_config(interface) for interface in interfaces]
    with monkeypatch.context() as clock:
        clock.setattr(sys.modules[main.build_topology.__module__], "utc_now", lambda: now)
        clock.setattr(monitoring, "utc_now", lambda: now)
        graph = main.build_topology(db)
    assert len(graph.nodes) == len(graph.edges) == 2
    counts = {edge.protocol_type: edge.local_monitor.sample_count for edge in graph.edges}
    assert counts == {"wireguard": 3, "gre": 1}
    return dict(tables=state, configs=digest(configs), topology=graph.model_dump(mode="json"))


def verify_access(db, credentials) -> None:
    from link42_api import main, schemas

    for agent in credentials["agents"]:
        node = main.require_agent(db, agent["node_id"], agent["token"])
        assert node.id == agent["node_id"]
        with pytest.raises(HTTPException) as invalid:
            main.require_agent(db, node.id, secrets.token_urlsafe(24))
        assert invalid.value.status_code == 401
    main.require_web_session(_bearer(credentials["web"]), db)
    integration = main.require_looking_glass_api_key(_bearer(credentials["integration"]), db)
    assert "looking_glass.bird.route" in integration.scopes
    account = main.login(schemas.LoginRequest(**credentials["user"]), db)
    assert account.username == "operator"
    main.require_web_session(_bearer(account.token), db)
    with pytest.raises(HTTPException) as expired:
        main.require_web_session(_bearer(credentials["web"]), db)
    assert expired.value.status_code == 401
    settings = main.get_controller_settings(db)
    assert settings.site_title == "双栈实验网" and settings.controller_url == "https://control.example.invalid"


def test_record_database(tmp_path, monkeypatch):
    with isolated_database(tmp_path, monkeypatch, legacy=True) as (case, path, key):
        from link42_api import database, main
        from link42_common.time import utc_now

        assert not any(case.iterdir()), "每次测试必须使用新的空目录"
        monkeypatch.setattr(main, "generate_wireguard_keypair", _keypair)
        monkeypatch.setattr(
            main, "generate_preshared_key", lambda: base64.b64encode(secrets.token_bytes(32)).decode(),
        )
        main.on_startup()
        with database.SessionLocal() as db:
            credentials = _seed(db, key)
        assert main.controller_version_in_database() == VERSION
        now = utc_now()
        with database.SessionLocal() as db:
            expected = business_state(db, now, monkeypatch)
        counts = {name: row[0] for name, row in expected["tables"].items()}
        assert len(counts) == 16 and sum(counts.values()) == 47 and counts["agent_tasks"] == 12
        print("旧版表名与行数（系统设置扣除单独核验的版本行）", counts)
        database.engine.dispose()
        write_private(case / "test.key", _read_private(key))
        pack(case, "original", path, now=now.isoformat(), credentials=credentials,
             expected=expected, image=logical_image(path))


def test_restore_database(tmp_path, monkeypatch):
    """分别用原始离线副本和新版自动备份在原版引导，禁止 0.6 对升级后的库写入。"""

    with isolated_database(tmp_path, monkeypatch, legacy=True) as (case, path, key):
        from link42_api import database, main, secret_store

        baseline = unpack(case, "original", path, key)
        now = datetime.fromisoformat(baseline["now"])
        for name in ("original", "backup"):
            if name == "backup":
                unpack(case, name, path, key)
            assert logical_image(path) == baseline["image"]
            secret_store.load_master_key.cache_clear()
            main.on_startup()
            assert main.controller_version_in_database() == VERSION
            assert not (key.parent / "initial-admin-password").exists()
            with database.SessionLocal() as db:
                assert business_state(db, now, monkeypatch) == baseline["expected"]
                verify_access(db, baseline["credentials"])
            database.engine.dispose()
            assert not any(Path(f"{path}-{suffix}").exists() for suffix in ("wal", "shm"))
            path.rename(path.with_name(f"restored-{name}.sqlite"))
