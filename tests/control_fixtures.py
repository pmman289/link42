"""控制面行为测试共享的内存数据库和节点身份。"""

import hashlib
import json

import pytest
from link42_api import models
from link42_api.config import settings
from link42_api.database import Base
from link42_api.system_settings import SETTING_CONTROLLER_URL, set_setting
from link42_common.security import hash_token
from link42_common.time import utc_now
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

IDENTITY = {"node_id": 1, "token": "control-fixture"}
UPGRADE_PLATFORM = {"service_manager": "systemd", "arch": "x86_64", "os": "linux", "glibc": "2.31"}


def prepare_upgrade_release(session, tmp_path, monkeypatch, version="0.7.0"):
    """隔离的发布目录和协议 1 载荷，用于实际领取校验，不执行资产。"""

    root = tmp_path / "test-releases"
    root.mkdir()
    monkeypatch.setattr(settings, "agent_release_dir", str(root))
    content = b"fixture only"
    (root / "asset").write_bytes(content)
    checksum = hashlib.sha256(content).hexdigest()
    asset = {"path": "asset", "sha256": checksum, "size": len(content)}
    manifest = {"latest": version, "releases": {version: {"assets": {"linux-x64": asset}}}}
    (root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    controller = "http://controller.test"
    set_setting(session, SETTING_CONTROLLER_URL, controller)
    session.get(models.Node, 1).agent_platform = UPGRADE_PLATFORM.copy()
    session.flush()
    return {
        "target_version": version,
        "download_url": f"{controller}/api/agent/releases/{version}/download?platform=linux-x64",
        "size": len(content), "sha256": checksum, "upgrade_mode": "binary",
    }


@pytest.fixture
def db():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    try:
        with Session(engine, autoflush=False) as session:
            session.add(models.Node(
                name="local", status="online", last_seen_at=utc_now(), endpoint_ips=["192.0.2.1"],
                agent_token_hash=hash_token(IDENTITY["token"]), agent_version="0.6.34",
                agent_capabilities=["agent.self_upgrade", "wireguard", "node_plugin.bird"],
                agent_platform={"service_manager": "systemd"},
            ))
            session.commit()
            yield session
    finally:
        engine.dispose()
