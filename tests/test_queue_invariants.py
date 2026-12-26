"""在隔离 SQLite 会话内验证能力变更、共享写入、依赖和队列顺序。"""

from concurrent.futures import ThreadPoolExecutor
import json
from threading import Barrier

import pytest
from control_fixtures import IDENTITY
from control_fixtures import db as db
from link42_api import models, schemas, secret_store
from link42_api.gre_service import enqueue_gre_apply_and_start
from link42_api.routes import agent
from link42_api.task_lifecycle import MAX_AGENT_TASK_DEPENDENCY_DEPTH, expire_task_if_overdue
from link42_api.task_queue import prefetch_task_candidates
from link42_common.connection_types import GRE_START_WITH_CONFIG, GRE_TASKS, WIREGUARD_TASKS
from link42_common.time import utc_now
from sqlalchemy import select, text
from test_polling_transactions import after_prefetch, captured_sql, poll
from test_polling_transactions import sessions as sessions


def pending(kind, **payload):
    return models.AgentTask(node_id=1, type=kind, payload=payload)


def succeed(db, task_id, **result):
    report = schemas.AgentTaskResultRequest(**IDENTITY, status="succeeded", result=result)
    assert agent.agent_task_result(task_id, report, db) == {"status": "recorded"}


@pytest.mark.parametrize("operation", ["validate", "apply", "apply_many"])
def test_bird_write_cannot_outlive_the_authorized_capability(db, operation):
    kind = f"node_plugin.bird.{operation}"
    task = pending(kind, path="bgp.conf", content="test configuration")
    task.dedup_key = f"bird:{operation}:fixture"
    db.add(task)
    db.commit()
    assert not poll(db, capabilities=["wireguard"])
    assert task.status == "failed" and kind in task.result["error"]
    assert not poll(db, capabilities=["wireguard", "node_plugin.bird"])
    assert task.status == "failed"


def test_legacy_wireguard_defaults_stop_at_first_explicit_snapshot(db):
    node = db.get(models.Node, 1)
    node.agent_version = node.agent_protocol_version = None
    node.agent_capabilities = []
    db.add_all([pending(WIREGUARD_TASKS.status), pending(WIREGUARD_TASKS.import_scan)])
    db.commit()
    assert poll(db) == [1, 2]

    db.add_all([pending(WIREGUARD_TASKS.status), pending(WIREGUARD_TASKS.import_scan)])
    db.commit()
    assert not poll(db, capabilities=[])
    assert node.agent_version is None and node.agent_capabilities == []
    assert not poll(db)
    assert poll(db, capabilities=["wireguard"]) == [3]
    assert poll(db, capabilities=["wg_quick_import"]) == [4]


def deploy_gre(db, *, combined):
    node = db.get(models.Node, 1)
    node.agent_capabilities = ["gre", GRE_START_WITH_CONFIG] if combined else ["gre"]
    endpoint = models.ConnectionEndpoint(
        connection=models.Connection(name="demo", protocol_type="gre"),
        node_id=1, role="local", interface_name="gre0", deployed_config="old",
        protocol_config={"outer_local_ip": "192.0.2.1", "outer_remote_ip": "192.0.2.2"},
    )
    db.add(endpoint)
    db.flush()
    enqueue_gre_apply_and_start(db, endpoint)
    db.commit()
    return endpoint


def test_gre_combined_deployment_cannot_be_downgraded_to_a_plain_start(db):
    endpoint = deploy_gre(db, combined=True)
    task = db.scalars(select(models.AgentTask)).one()
    assert task.type == GRE_TASKS.start and task.payload["start_with_config"] is True
    assert not poll(db, capabilities=["gre"])
    assert task.status == endpoint.runtime_status == "failed"
    assert task.started_at is None and endpoint.deployed_config == "old"


@pytest.mark.parametrize("result", [{}, {"config_applied": False}, {"config_applied": 1}, {"config_applied": True}])
def test_combined_gre_requires_boolean_configuration_receipt(db, result):
    endpoint = deploy_gre(db, combined=True)
    task_id, = poll(db)
    succeed(db, task_id, **result)
    task = db.get(models.AgentTask, task_id)
    if result.get("config_applied") is True:
        assert task.status == "succeeded" and endpoint.runtime_status == "running"
        assert "192.0.2.2" in endpoint.deployed_config
    else:
        assert task.status == endpoint.runtime_status == "failed"
        assert endpoint.deployed_config == "old"


def test_legacy_gre_still_applies_then_starts_without_new_receipt(db):
    endpoint = deploy_gre(db, combined=False)
    apply, start = db.scalars(select(models.AgentTask).order_by(models.AgentTask.id))
    assert apply.type == GRE_TASKS.apply_config and start.type == GRE_TASKS.start
    assert "start_with_config" not in start.payload and start.payload["depends_on_task_id"] == apply.id
    assert poll(db) == [apply.id]
    succeed(db, apply.id)
    assert poll(db) == [start.id]
    succeed(db, start.id)
    assert start.status == "succeeded" and endpoint.runtime_status == "running"
    assert "192.0.2.2" in endpoint.deployed_config


@pytest.mark.parametrize(("kind", "payload", "capabilities", "reason"), [
    (GRE_TASKS.apply_config, {"outer_local_ip": "fe80::1%eth0"}, ["gre"], "encaplimit"),
    (GRE_TASKS.start, {"outer_remote_ip": "2001:db8::1"}, ["gre", "gre.ipv6"], "encaplimit"),
    ("middleware.udp2raw.apply", {"raw_mode": "icmp"}, ["middleware.udp2raw"], "ICMP"),
    ("middleware.install", {"plugin": "udp2raw"}, ["middleware.install"], "udp2raw"),
    ("middleware.install", {"plugin": "mimic"}, ["middleware.install"], "installing mimic"),
    ("middleware.install", {"plugin": "mimic"}, ["middleware.install", "middleware.install.mimic"], "kernel"),
    ("middleware.mimic.apply", {"plugin": "mimic"}, ["middleware.mimic"], "kernel"),
])
def test_lost_capability_fails_snapshot_and_dependent_but_not_unrelated_work(db, kind, payload, capabilities, reason):
    node = db.get(models.Node, 1)
    node.agent_platform = {"service_manager": "systemd", "kernel_version": "6.6.1"}
    task = pending(kind, **payload)
    db.add(task)
    db.flush()
    dependent = pending(WIREGUARD_TASKS.start, depends_on_task_id=task.id)
    ready = pending(WIREGUARD_TASKS.status)
    db.add_all([dependent, ready])
    db.commit()
    platform = {"service_manager": "systemd", "kernel_version": "6.1.0"}
    assert poll(db, capabilities=["wireguard", *capabilities], platform=platform) == [ready.id]
    assert task.status == dependent.status == "failed"
    assert reason in task.result["error"]
    assert task.started_at is None and dependent.result["dependency_task_id"] == task.id
    if kind == "middleware.install" and payload["plugin"] == "mimic":
        assert node.middleware_install_status == "mimic_failed"


def test_downgrade_keeps_cleanup_available(db):
    db.add_all([
        pending(GRE_TASKS.stop, outer_local_ip="2001:db8::1"),
        pending("middleware.mimic.delete", plugin="mimic"),
    ])
    db.commit()
    assert poll(db, capabilities=["gre", "middleware.mimic"], platform={}) == [1, 2]


@pytest.mark.parametrize("kind", ["agent.self_upgrade", "middleware.install"])
def test_lost_base_capability_ends_node_queue_state(db, kind):
    node = db.get(models.Node, 1)
    if kind == "agent.self_upgrade":
        node.agent_update_status = "queued"
        task = pending(kind, target_version="0.7.0")
    else:
        node.middleware_install_status = "mimic_installing"
        task = pending(kind, plugin="mimic")
    db.add_all([task, pending(WIREGUARD_TASKS.status)])
    db.commit()
    assert poll(db, capabilities=["wireguard"]) == [2]
    assert task.status == "failed" and task.started_at is None
    if kind == "agent.self_upgrade":
        assert node.agent_update_status == "failed"
    else:
        assert node.middleware_install_status == "mimic_failed"


@pytest.mark.parametrize("kind", ["node_plugin.bird.apply", "node_plugin.bird.apply_many"])
def test_legacy_bird_rollback_preserves_diagnostics_and_fails_dependents(db, kind):
    task = pending(kind)
    db.add(task)
    db.flush()
    following = pending(WIREGUARD_TASKS.start, depends_on_task_id=task.id)
    db.add(following)
    db.commit()
    assert poll(db) == [task.id]
    diagnostics = {"applied": False, "restored": True, "check": {"returncode": 0}, "reload": {"returncode": 1}}
    succeed(db, task.id, **diagnostics)
    assert task.status == "failed" and task.result["error"]
    assert {key: task.result[key] for key in diagnostics} == diagnostics
    assert not poll(db) and following.status == "failed"


@pytest.mark.parametrize(("first", "next_task", "platform"), [
    ("middleware.udp2raw.apply", "middleware.udp2raw.stop", "systemd"),
    ("middleware.mimic.apply", "middleware.mimic.start", "systemd"),
    ("middleware.install", "middleware.mimic.delete", "systemd"),
    ("middleware.udp2raw.stop", "middleware.mimic.apply", "systemd"),
    (WIREGUARD_TASKS.apply_config, GRE_TASKS.start, "openwrt-uci"),
    (GRE_TASKS.stop, WIREGUARD_TASKS.delete_config, "openwrt-uci"),
])
def test_two_simultaneous_polls_serialize_shared_files_across_interfaces(
    sessions, monkeypatch, first, next_task, platform,
):
    def job(kind, index):
        if kind == "middleware.install":
            return pending(kind, plugin="mimic")
        if kind.startswith("gre."):
            return pending(kind, connection_endpoint_id=index)
        return pending(kind, interface_id=index)

    with sessions.begin() as db:
        node = db.get(models.Node, 1)
        node.agent_capabilities = [
            "gre", "wireguard", "middleware.udp2raw", "middleware.mimic",
            "middleware.install", "middleware.install.mimic",
        ]
        node.agent_platform = {"service_manager": platform, "kernel_version": "6.12.1"}
        db.add_all([job(first, 1), job(next_task, 2), pending(WIREGUARD_TASKS.status)])

    def worker(_):
        with sessions() as db:
            return poll(db)

    with monkeypatch.context() as patch:
        after_prefetch(patch, Barrier(2, timeout=10).wait)
        with ThreadPoolExecutor(max_workers=2) as workers:
            assert sorted(workers.map(worker, range(2), timeout=15)) == [[], [1, 3]]
    with sessions() as db:
        assert not poll(db)
        succeed(db, 1)
        assert poll(db) == [2]


def test_middleware_retains_interface_lock_but_unrelated_linux_devices_can_run(db):
    db.add_all([
        pending("middleware.udp2raw.stop", interface_id=1),
        pending(WIREGUARD_TASKS.start, interface_id=1),
        pending(WIREGUARD_TASKS.start, interface_id=2),
        pending(GRE_TASKS.start, connection_endpoint_id=1),
    ])
    db.commit()
    assert poll(db, capabilities=["middleware.udp2raw", "wireguard", "gre"]) == [1, 3, 4]
    assert not poll(db)
    succeed(db, 1)
    assert poll(db) == [2]


def test_shared_service_wait_preserves_device_order_without_holding_an_idle_service(db, monkeypatch):
    monkeypatch.setattr(agent, "AGENT_TASK_POLL_SCAN_LIMIT", 1)
    db.add_all([
        pending("middleware.udp2raw.apply", interface_id=1),
        pending("middleware.udp2raw.start", interface_id=2),
        pending(WIREGUARD_TASKS.start, interface_id=2),
        pending(WIREGUARD_TASKS.start, interface_id=3),
    ])
    db.commit()
    assert poll(db, capabilities=["middleware.udp2raw", "wireguard"]) == [1, 4]
    assert not poll(db)
    succeed(db, 1)
    assert poll(db) == [2]
    succeed(db, 2)
    assert poll(db) == [3]

    db.add_all([
        pending("middleware.udp2raw.stop", interface_id=2),
        pending("middleware.udp2raw.stop", interface_id=5),
    ])
    db.commit()
    assert poll(db) == [6]


def test_failed_rename_still_redirects_cleanup_to_the_previous_device(db):
    deployment = pending(
        WIREGUARD_TASKS.apply_config, interface_id=1, interface_name="new", previous_interface_name="old",
        rename_with_rollback=True, config_identity="wg:1:current",
    )
    deployment.status = "failed"
    db.add_all([deployment, pending(
        WIREGUARD_TASKS.stop, depends_on_task_id=1, continue_after_dependency_failure=True,
        interface_id=1, interface_name="new", config_identity="wg:1:current",
    )])
    db.commit()
    stop, = agent.agent_poll(schemas.AgentPollRequest(**IDENTITY), db).tasks
    assert stop.payload["interface_name"] == "old"
    assert db.get(models.AgentTask, stop.id).payload["interface_name"] == "old"


@pytest.mark.parametrize("individual", [True, False])
def test_running_task_without_either_timestamp_releases_its_resource(db, individual):
    old = pending(WIREGUARD_TASKS.start, interface_id=3)
    old.status = "running"
    db.add_all([old, pending(WIREGUARD_TASKS.stop, interface_id=3)])
    db.commit()
    # 在内存库中模拟历史可空表，不修改当前版本的列约束。
    db.execute(text("CREATE TEMP TABLE agent_tasks AS SELECT * FROM main.agent_tasks"))
    db.execute(text("UPDATE temp.agent_tasks SET created_at = NULL WHERE id = 1"))
    db.commit()
    if individual:
        assert expire_task_if_overdue(db, old, utc_now())
    assert poll(db) == [2]
    assert old.status == "failed" and old.finished_at is not None


def test_legacy_encrypted_document_still_reserves_the_running_device(db):
    first = pending(WIREGUARD_TASKS.start, interface_id=42)
    first.status = "running"
    db.add_all([first, pending(WIREGUARD_TASKS.stop, interface_id=42), pending(WIREGUARD_TASKS.start, interface_id=43)])
    db.flush()
    db.execute(text("UPDATE agent_tasks SET payload = :old WHERE id = 1"), {
        "old": json.dumps(secret_store.encrypt_json_document(first.payload)),
    })
    db.commit()
    assert poll(db) == [3]
    succeed(db, 1)
    assert poll(db) == [2]


@pytest.mark.parametrize("column", ["queue", "priority"])
def test_nullable_legacy_order_fields_cannot_hide_the_remainder(db, monkeypatch, column):
    monkeypatch.setattr(agent, "AGENT_TASK_POLL_SCAN_LIMIT", 2)
    db.add_all([pending(GRE_TASKS.start), pending(GRE_TASKS.start), pending(WIREGUARD_TASKS.status)])
    db.commit()
    db.execute(text("CREATE TEMP TABLE agent_tasks AS SELECT * FROM main.agent_tasks"))
    db.execute(text(f"UPDATE temp.agent_tasks SET {column} = NULL WHERE id < 3"))
    db.commit()
    assert poll(db) == [3]


def test_long_queue_reads_dependency_ids_in_batches_without_opening_configs(db, monkeypatch):
    roots = [models.AgentTask(
        node_id=1, type=WIREGUARD_TASKS.apply_config, status="running",
        payload={"config": "running configuration"}, result={"detail": "running diagnostic"},
    ) for _ in range(12)]
    db.add_all(roots)
    db.flush()
    db.add_all(pending(GRE_TASKS.apply_config, data="unsupported") for _ in range(110))
    db.add_all(pending(WIREGUARD_TASKS.start, depends_on_task_id=roots[index % len(roots)].id) for index in range(205))
    ready = pending(WIREGUARD_TASKS.status)
    db.add(ready)
    db.flush()
    ready_id = ready.id
    db.commit()
    db.expunge_all()
    decrypt = secret_store.decrypt_text
    opened = []

    def track(value):
        decoded = decrypt(value)
        if decoded in {"running configuration", "running diagnostic", "unsupported"}:
            opened.append(decoded)
        return decoded

    monkeypatch.setattr(secret_store, "decrypt_text", track)
    with captured_sql(db) as statements:
        assert poll(db) == [ready_id]
    assert opened == []
    assert len([sql for sql in statements if "ORDER BY agent_tasks.queue =" in sql]) == 2
    assert len(statements) <= 20


def test_candidate_order_survives_page_boundaries_and_an_older_identity_map(db):
    tasks = [pending(WIREGUARD_TASKS.status) for _ in range(10)]
    for index, task in enumerate(tasks):
        task.queue = "query" if index % 2 else "control"
        task.priority = index % 3
    db.add_all(tasks)
    db.commit()
    assert tasks[1].priority == 1
    db.execute(text("UPDATE agent_tasks SET priority = 0 WHERE id = 2"))
    result = [item.id for page in prefetch_task_candidates(db, 1, 2) for item in page]
    assert result == [1, 7, 5, 3, 9, 2, 4, 10, 8, 6]


@pytest.mark.parametrize("case", ["legacy_string", "cycle", "missing", "another_node", "too_deep"])
def test_dependency_prefetch_keeps_legacy_chain_checks(db, case):
    count = MAX_AGENT_TASK_DEPENDENCY_DEPTH + 1 if case == "too_deep" else 2
    if case == "another_node":
        db.add(models.Node(name="other", agent_token_hash="unused"))
        db.flush()
    for index in range(count):
        payload = {"depends_on_task_id": str(index)} if index else {}
        if index == 0 and case in {"cycle", "missing"}:
            payload = {"depends_on_task_id": "2" if case == "cycle" else "999"}
        db.add(models.AgentTask(
            node_id=2 if case == "another_node" and index == 0 else 1,
            type=WIREGUARD_TASKS.status, status="succeeded", payload=payload,
        ))
    task = pending(WIREGUARD_TASKS.start, depends_on_task_id=count)
    db.add(task)
    db.commit()
    if case == "legacy_string":
        assert poll(db) == [task.id]
    else:
        assert not poll(db)
        expected = {"cycle": "cycle", "missing": "not found", "another_node": "another node", "too_deep": "too deep"}
        assert task.status == "failed" and expected[case] in task.result["error"]


def test_earlier_dependency_read_does_not_change_later_explicit_refresh(sessions):
    with sessions.begin() as db:
        parent = pending(WIREGUARD_TASKS.status, name="before")
        parent.status = "succeeded"
        db.add_all([parent, pending(WIREGUARD_TASKS.start, depends_on_task_id=1)])
    with sessions() as db:
        parent = db.get(models.AgentTask, 1)
        assert poll(db) == [2]
        db.refresh(parent)
    assert parent.payload == {"name": "before"}
