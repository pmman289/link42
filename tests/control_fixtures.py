"""控制面行为测试共享的内存数据库和节点身份。"""

import pytest
from link42_api import models
from link42_api.database import Base
from link42_common.security import hash_token
from link42_common.time import utc_now
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

IDENTITY = {"node_id": 1, "token": "control-fixture"}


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
