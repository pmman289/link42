"""节点插件的能力、版本门槛和写入前校验。"""

import shlex

from fastapi import HTTPException
import pytest
from pydantic import ValidationError
from sqlalchemy import select

from control_fixtures import db as db
from link42_agent import middleware
from link42_api import models, schemas
from link42_api.routes import plugins
from link42_api.wireguard_middleware import normalize_mimic_config


@pytest.mark.parametrize("version,supported", [("0.5.8", False), ("0.5.9", True), ("0.5.9+local", True)])
def test_bird_directory_matches_node_status_and_dispatch_gate(db, version, supported):
    node = db.get(models.Node, 1)
    node.agent_version = version
    db.commit()
    descriptor = next(value for value in plugins.list_node_plugins() if value["type"] == "bird")
    current = next(value for value in plugins.list_node_plugins_for_node(1, db) if value["type"] == "bird")
    assert descriptor["min_agent_version"] == current["min_agent_version"] == "0.5.9"
    assert current["version_supported"] is current["available"] is supported
    action = schemas.NodePluginActionRequest(payload={})
    if supported:
        assert plugins.request_node_plugin_action(1, "bird", "list", action, db).status == "pending"
    else:
        with pytest.raises(HTTPException) as error:
            plugins.request_node_plugin_action(1, "bird", "list", action, db)
        assert error.value.status_code == 409 and db.scalar(select(models.AgentTask)) is None


def test_plugin_dispatch_ignores_cached_online_state(db):
    cached = db.get(models.Node, 1)
    db.execute(
        models.Node.__table__.update().where(models.Node.id == 1).values(status="offline")
    )
    assert cached.status == "online"
    with pytest.raises(HTTPException) as error:
        plugins.request_node_plugin_action(1, "bird", "status", schemas.NodePluginActionRequest(payload={}), db)
    assert error.value.status_code == 409 and db.scalar(select(models.AgentTask)) is None


@pytest.mark.parametrize("field", ["local_bind_interface", "peer_bind_interface"])
def test_mimic_whitespace_is_not_an_interface(field):
    values = {"local_bind_interface": "eth0", "peer_bind_interface": "eth1", field: "  "}
    with pytest.raises(HTTPException) as error:
        normalize_mimic_config(schemas.MimicMiddlewareConfig(enabled=True, **values))
    assert error.value.status_code == 400


def test_invalid_mimic_link_type_rejected_at_api():
    with pytest.raises(ValidationError):
        schemas.MimicMiddlewareConfig(link_type="other")
    for kind in ("eth", "none"):
        assert schemas.MimicMiddlewareConfig(link_type=kind).link_type == kind


UDP = {
    "mode": "client", "listen_host": "127.0.0.1", "listen_port": 5000,
    "remote_host": "2001:db8::1", "remote_port": 5001,
}


@pytest.mark.parametrize("invalid", ["x" * 1000, "端" * 334, "first\u2028second", "first\u2029third", "bad\x85next"])
def test_udp2raw_character_and_byte_limits_are_shared(invalid):
    with pytest.raises(ValidationError):
        schemas.Udp2RawMiddlewareConfig(password=invalid)
    with pytest.raises(ValueError) as error:
        middleware.build_udp2raw_args({**UDP, "password": invalid})
    assert invalid not in str(error.value)


def test_udp2raw_byte_limit_and_log_verbosity():
    password = "端" * 333
    model = schemas.Udp2RawMiddlewareConfig(password=password)
    assert password not in repr(model)
    args = shlex.split(middleware.build_udp2raw_args({**UDP, "password": password}))
    assert args[args.index("-k") + 1] == password
    assert args[args.index("--log-level") + 1] == "3"


def test_udp2raw_combined_file_limit_is_atomic(tmp_path, monkeypatch):
    path = tmp_path / "server"
    middleware.upsert_instance(path, "first", "-k '测试'")
    original = path.read_bytes()
    monkeypatch.setattr(middleware, "MAX_MANAGED_MIDDLEWARE_CONFIG_BYTES", len(original) + 16)
    with pytest.raises(ValueError, match="too large"):
        middleware.upsert_instance(path, "second", "-k '测试'")
    assert path.read_bytes() == original
    assert middleware.instance_exists(path, "first")
    middleware.remove_instance(path, "first")
    assert not path.exists()


@pytest.mark.parametrize("host", ["[::1]:443", "host:443", "bad::port", "192.0.2.999", "[bad]", "fe80::1%-x",
                                  "word..example", ".", "trailing-.example", "a" * 64 + ".test"])
def test_peer_rejects_ambiguous_hosts_before_enqueuing(host):
    with pytest.raises(ValidationError):
        schemas.PeerCreate(public_key="test", endpoint_host=host, endpoint_port=51820, allowed_ips=["::/0"])


@pytest.mark.parametrize("host", ["[fe80::1%eth0]", "[2001:db8::1]", "UPPER.Example.", "192.0.2.2", "host_2"])
def test_peer_accepts_ip_and_deployment_dns_names(host):
    peer = schemas.PeerCreate(public_key="test", endpoint_host=host, endpoint_port=51820, allowed_ips=["::/0"])
    assert peer.endpoint_host == host.strip("[]")
