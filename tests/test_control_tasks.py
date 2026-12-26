"""不运行实际 Agent，验证领取、迟到结果、重启回执和幂等处理。"""

from datetime import timedelta

import pytest
from control_fixtures import IDENTITY, UPGRADE_PLATFORM, prepare_upgrade_release
from control_fixtures import db as db
from fastapi import HTTPException
from link42_api import models, schemas
from link42_api.node_tasks import enqueue_node_task, lock_node
from link42_api.routes import agent, plans, tasks
from link42_api.upgrade_progress import RESTART_CONFIRMATION_TIMEOUT
from link42_api.wireguard_tasks import create_interface_task
from link42_common.connection_types import WIREGUARD_TASKS
from link42_common.time import utc_now
from pydantic import ValidationError

TARGET = "0.7.1"
UPGRADE = {"upgrade_id": "ab" * 16, "target_version": TARGET}


def pending(db, kind="wireguard.status", **payload):
    task = models.AgentTask(node_id=1, type=kind, payload=payload)
    db.add(task)
    db.flush()
    return task


@pytest.fixture
def release(db, tmp_path, monkeypatch):
    db.get(models.Node, 1).agent_version = "0.7.0"
    return prepare_upgrade_release(db, tmp_path, monkeypatch, TARGET)


def upgrade(db, release, **changes):
    node = db.get(models.Node, 1)
    node.agent_update_status = "queued"
    return pending(db, "agent.self_upgrade", **{**UPGRADE, **release, **changes})


def poll(db, **metadata):
    return [t.id for t in agent.agent_poll(schemas.AgentPollRequest(**IDENTITY, **metadata), db).tasks]


def report(db, task, **result):
    body = schemas.AgentTaskResultRequest(**IDENTITY, status="succeeded", result=result)
    assert agent.agent_task_result(task.id, body, db) == {"status": "recorded"}


def heartbeat(db, version, status, **changes):
    receipt = {**UPGRADE, "status": status, **changes}
    payload = schemas.AgentHeartbeatRequest(
        **IDENTITY, agent_version=version, platform={**UPGRADE_PLATFORM, "agent_upgrade": receipt},
    )
    assert agent.agent_heartbeat(payload, db) == {"status": "ok"}


def test_upgrade_drains_the_queue_and_waits_for_confirmed_restart(db, release):
    before, install, after = pending(db), upgrade(db, release), pending(db)
    db.commit()
    assert poll(db) == [before.id]
    assert not poll(db)
    report(db, before)
    assert poll(db) == [install.id]
    assert not poll(db)
    report(db, install, status="staged")
    assert not poll(db)
    receipt = {**UPGRADE, "status": "restarting"}
    assert not poll(db, agent_version=TARGET, platform={"agent_upgrade": receipt})
    node = db.get(models.Node, 1)
    assert node.agent_update_status == "restarting"
    heartbeat(db, TARGET, "staged")
    assert node.agent_update_status == "restarting"
    heartbeat(db, TARGET, "healthy")
    assert node.agent_update_status == "ok" and "agent_upgrade" not in node.agent_platform
    assert poll(db) == [after.id]


def test_reinstall_requires_matching_receipt_and_does_not_trust_an_old_attempt(db, release):
    node = db.get(models.Node, 1)
    node.agent_version = TARGET
    task = upgrade(db, release, force=True, current_version=TARGET)
    db.commit()
    heartbeat(db, TARGET, "healthy")
    assert task.status == "pending" and node.agent_update_status == "queued"
    assert poll(db) == [task.id]
    report(db, task, status="staged")
    assert not poll(db, agent_version=TARGET)
    heartbeat(db, TARGET, "healthy", upgrade_id="cd" * 16)
    heartbeat(db, TARGET, "failed", target_version="0.6.34")
    heartbeat(db, "0.6.34", "healthy")
    assert node.agent_update_status == "staged"
    heartbeat(db, TARGET, "rolled_back", error="token=redacted-value")
    assert node.agent_update_status == "rolled_back"
    assert node.agent_last_error and "redacted-value" not in node.agent_last_error
    heartbeat(db, TARGET, "healthy")
    assert node.agent_update_status == "rolled_back"
    assert task.status == "succeeded" and task.result["status"] == "staged"


@pytest.mark.parametrize("status,expected", [("healthy", "succeeded"), ("failed", "failed"), ("rolled_back", "failed")])
def test_final_receipt_recovers_a_missing_result_once(db, release, status, expected):
    task, following = upgrade(db, release), pending(db)
    db.commit()
    assert poll(db) == [task.id]
    heartbeat(db, TARGET, status)
    assert task.status == expected and task.finished_at is not None
    assert db.get(models.Node, 1).agent_update_status == ("ok" if status == "healthy" else status)
    first = task.finished_at
    heartbeat(db, TARGET, status)
    assert task.finished_at == first
    assert poll(db) == [following.id]


def test_unconfirmed_restart_times_out_and_releases_queue(db, release):
    task, following = upgrade(db, release), pending(db)
    db.commit()
    assert poll(db) == [task.id]
    report(db, task, status="staged")
    task.finished_at = utc_now() - RESTART_CONFIRMATION_TIMEOUT
    db.commit()
    assert poll(db) == [following.id]
    assert db.get(models.Node, 1).agent_update_status == "failed"


def test_legacy_version_transition_requires_the_right_target(db, release):
    task, following = upgrade(db, release), pending(db)
    db.commit()
    assert poll(db) == [task.id]
    report(db, task, status="staged")
    assert not poll(db, agent_version="0.6.35")
    assert poll(db, agent_version=TARGET) == [following.id]
    assert db.get(models.Node, 1).agent_update_status == "ok"


def test_omitted_metadata_preserves_snapshot_but_empty_fields_clear_it(db):
    node = db.get(models.Node, 1)
    assert not poll(db)
    assert "wireguard" in node.agent_capabilities
    assert node.agent_platform == {"service_manager": "systemd"}
    assert not poll(db, capabilities=[], platform={})
    assert node.agent_capabilities == [] and node.agent_platform == {}


@pytest.mark.parametrize("bad_id", [True, 0, -1, 2**63, 1.25])
def test_agent_identity_rejects_invalid_database_ids(bad_id):
    with pytest.raises(ValidationError):
        schemas.AgentPollRequest(node_id=bad_id, token="token")


def test_duplicate_active_upgrade_reuses_only_the_same_target(db, release):
    existing = upgrade(db, release)
    db.commit()
    lock_node(db, 1)
    duplicate = models.AgentTask(node_id=1, type=existing.type, payload={**UPGRADE, "upgrade_id": "cd" * 16})
    assert enqueue_node_task(db, duplicate) == (existing, False)
    duplicate.payload = {**UPGRADE, "target_version": "0.8.0"}
    with pytest.raises(HTTPException) as exc:
        enqueue_node_task(db, duplicate)
    assert exc.value.status_code == 409


def test_bird_writes_share_one_working_directory_but_unrelated_tasks_can_run(db):
    first = pending(db, "node_plugin.bird.validate")
    second = pending(db, "node_plugin.bird.apply_many")
    unrelated = pending(db)
    db.commit()
    assert poll(db) == [first.id, unrelated.id]
    assert not poll(db)
    report(db, first)
    assert poll(db) == [second.id]


@pytest.mark.parametrize("state", ["pending", "running"])
@pytest.mark.parametrize("reader", ["plan", "task"])
def test_expiry_does_not_require_a_polling_agent(db, state, reader):
    plan = models.ChangePlan(title="demo", summary="demo", status="confirmed")
    task = pending(db)
    task.change_plan = plan
    task.status = state
    task.started_at = utc_now() - timedelta(hours=3) if state == "running" else None
    task.deadline_at = utc_now() - timedelta(minutes=5)
    db.commit()
    if reader == "plan":
        plans.get_change_plan(plan.id, db)
    else:
        tasks.get_agent_task_status(task.id, db)
    assert task.status == plan.status == "failed"
    with pytest.raises(HTTPException) as exc:
        report(db, task)
    assert exc.value.status_code == 409


@pytest.mark.parametrize("reason", ["late", "dry_run"])
def test_unapplied_config_cannot_become_deployment_baseline(db, reason):
    interface = models.WireGuardInterface(node_id=1, name="wg-demo", deployed_config="original")
    db.add(interface)
    db.flush()
    task = create_interface_task(interface, WIREGUARD_TASKS.apply_config, {"config": "next"})
    task.status = "running"
    task.started_at = utc_now() - timedelta(hours=3 if reason == "late" else 0)
    db.add(task)
    db.commit()
    report(db, task, dry_run=reason == "dry_run")
    assert task.status == "failed"
    assert interface.deployed_config == "original"
    if reason == "dry_run":
        assert task.result["error_code"] == "dry_run"
