"""部署确认边界、连接实例和并发写入的回归。"""

from datetime import timedelta

import pytest
from control_fixtures import db as db
from fastapi import HTTPException
from http_fixtures import browser as browser
from link42_api import models, schemas
from link42_api.database import Base
from link42_api.gre_service import gre_task_payload
from link42_api.routes import connections, interfaces, nodes, plans
from link42_common.connection_types import GRE_TASKS, WIREGUARD_TASKS
from link42_common.time import utc_now
from pydantic import ValidationError
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session


def legacy_plan(**changes):
    task = {"node_id": 1, "interface_name": "wg0", "config": "old", **changes}
    return models.ChangePlan(
        title="legacy", summary="demo", diff="changed",
        payload={"task_type": WIREGUARD_TASKS.apply_config, "task_payload": task},
    )


@pytest.mark.parametrize("case", [
    "invalid_kind", "invalid_action", "invalid_node", "invalid_interface", "node_mismatch",
    "dependency", "existing", "missing_name", "unsafe_name",
])
def test_invalid_legacy_plan_never_enqueues_a_write(db, case):
    plan = legacy_plan()
    body = plan.payload["task_payload"]
    if case == "invalid_kind":
        plan.payload["task_type"] = "agent.self_upgrade"
    elif case == "invalid_action":
        plan.payload["post_confirm"] = {"unknown": 1}
    elif case == "invalid_node":
        body["node_id"] = 2**63
    elif case == "invalid_interface":
        body["interface_id"] = 2**63
    elif case == "node_mismatch":
        plan.affected_node_ids = [2]
    elif case == "dependency":
        body["depends_on_task_id"] = 12
    elif case == "existing":
        db.add(models.WireGuardInterface(node_id=1, name="wg0"))
    elif case == "missing_name":
        body.pop("interface_name")
    else:
        body["interface_name"] = "-invalid"
    db.add(plan)
    db.commit()
    with pytest.raises(HTTPException) as caught:
        plans.confirm_change_plan(plan.id, db)
    assert caught.value.status_code in (400, 409)
    assert plan.status == "draft"
    assert db.scalar(select(func.count(models.AgentTask.id))) == 0


def test_stale_session_cannot_delete_a_wireguard_interface_started_by_another_request(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'state.db'}")
    Base.metadata.create_all(engine)
    try:
        with Session(engine, autoflush=False) as stale:
            stale.add(models.Node(name="wg-node", agent_token_hash="hash", status="online", last_seen_at=utc_now()))
            stale.add(models.WireGuardInterface(node_id=1, name="wg0", runtime_status="stopped"))
            stale.commit()
            target = stale.get(models.WireGuardInterface, 1)
            assert target.runtime_status == "stopped"
            with Session(engine) as newer:
                newer.get(models.WireGuardInterface, 1).runtime_status = "running"
                newer.commit()
            with pytest.raises(HTTPException) as caught:
                interfaces.delete_interface(1, stale, delete_node_config=True)
            assert caught.value.status_code == 409
            assert target.runtime_status == "running"
            assert stale.scalar(select(func.count(models.AgentTask.id))) == 0
    finally:
        engine.dispose()


def gre_connection(db):
    db.get(models.Node, 1).agent_capabilities = ["gre"]
    connection = models.Connection(protocol_type="gre", name="gre0", status="running", source="created")
    connection.endpoints.append(models.ConnectionEndpoint(
        node_id=1, role="local", interface_name="gre0", runtime_status="running",
        tunnel_ips=["10.0.0.1/30"], protocol_config={"outer_local_ip": "192.0.2.1", "outer_remote_ip": "192.0.2.2"},
    ))
    db.add(connection)
    db.commit()
    return connection


def test_gre_start_is_idempotent_and_same_name_edit_does_not_overtake_stop(db):
    connection = gre_connection(db)
    ref = f"gre:{connection.id}"
    assert connections.start_connection(ref, db).status == "running"
    assert db.scalar(select(func.count(models.AgentTask.id))) == 0
    connections.stop_connection(ref, db)
    edit = schemas.GreManualConnectionUpdate(
        interface_name="gre0", outer_local_ip="192.0.2.1", outer_remote_ip="192.0.2.3",
        tunnel_ips=["10.0.0.1/30"], risk_accepted=True,
    )
    with pytest.raises(HTTPException) as caught:
        connections.update_manual_connection(ref, edit, db)
    assert caught.value.status_code == 409
    assert connection.endpoints[0].protocol_config["outer_remote_ip"] == "192.0.2.2"
    assert list(db.scalars(select(models.AgentTask.type))) == [GRE_TASKS.stop]


def test_gre_legacy_extensions_cannot_replace_task_identity(db):
    endpoint = gre_connection(db).endpoints[0]
    endpoint.protocol_config = {
        **endpoint.protocol_config, "node_id": 2, "interface_name": "wrong", "depends_on_task_id": 412,
    }
    snapshot = gre_task_payload(endpoint)
    assert snapshot["node_id"] == 1 and snapshot["interface_name"] == "gre0"
    assert "depends_on_task_id" not in snapshot


def test_edit_and_rotation_use_current_runtime_state(db):
    db.get(models.Node, 1).last_seen_at = utc_now() - timedelta(days=1)
    db.commit()
    assert nodes.update_node(1, schemas.NodeUpdate(region="stale"), db).status == "offline"
    assert nodes.rotate_agent_token(1, db).node.status == "offline"


@pytest.mark.parametrize("name", ["-option", "..", "."])
def test_device_names_cannot_be_command_options_or_directory_markers(name):
    with pytest.raises(ValidationError):
        schemas.GreManualConnectionCreate(
            interface_name=name, outer_local_ip="192.0.2.1", outer_remote_ip="192.0.2.2",
            tunnel_ips=["10.0.0.1/30"], risk_accepted=True,
        )
    with pytest.raises(ValidationError):
        schemas.InterfaceCreate(name=name)


def test_invalid_url_ids_are_rejected_before_database_binding(browser):
    for raw in ("0", "-1", "1.0", "1_0", str(2**63)):
        assert browser.get(f"/api/nodes/{raw}").status_code == 422
        assert browser.get(f"/api/connections/gre:{raw}").status_code == 404
    assert browser.get(f"/api/nodes/{2**63 - 1}").status_code == 404
