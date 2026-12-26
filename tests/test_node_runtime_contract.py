"""以内存控制面核对 AgentClient 实际发送的协议 v1 数据，禁止发起网络连接。"""
from __future__ import annotations

import ast
from contextlib import contextmanager
import io
import json
from pathlib import Path
import subprocess
from unittest.mock import Mock

import pytest

from control_fixtures import IDENTITY, UPGRADE_PLATFORM, prepare_upgrade_release, db as db
from link42_agent import main, system
from link42_agent.client import AgentClient
from link42_agent.config import AgentConfig
from link42_agent.protocol import MONITOR_POLL, TASK_POLL
from link42_agent.service_manager import DirectWgQuickManager
from link42_api import models, schemas
from link42_api.routes import agent
from link42_common.version import AGENT_PROTOCOL_VERSION, AGENT_VERSION


PLATFORM = main.AgentSnapshot(["wireguard", "agent.self_upgrade"], UPGRADE_PLATFORM.copy())


@pytest.fixture
def node(db, tmp_path, monkeypatch):
    def reject_process(*args, **kwargs):
        pytest.fail("protocol tests must never spawn a subprocess")

    monkeypatch.setattr(subprocess, "Popen", reject_process)
    monkeypatch.setattr(system, "run_command", reject_process)
    config = AgentConfig("http://controller.test", **IDENTITY, wireguard_dir=str(tmp_path / "wireguard"))
    client = AgentClient(config)
    routes = {
        "/api/agent/register": (schemas.AgentRegisterRequest, agent.agent_register),
        "/api/agent/heartbeat": (schemas.AgentHeartbeatRequest, agent.agent_heartbeat),
        TASK_POLL: (schemas.AgentPollRequest, agent.agent_poll),
        MONITOR_POLL: (schemas.AgentPollRequest, agent.agent_link_monitor_poll),
    }
    reports = []

    @contextmanager
    def transport(request, timeout):
        assert request.get_method() == "POST" and timeout > 0
        path = request.selector
        if path in routes:
            model, handler = routes[path]
            result = handler(model.model_validate_json(request.data), db)
        else:
            task_id = int(path.split("/")[-2])
            assert path == f"/api/agent/tasks/{task_id}/result"
            payload = schemas.AgentTaskResultRequest.model_validate_json(request.data)
            result = agent.agent_task_result(task_id, payload, db)
            reports.append((task_id, payload.status, payload.result))
        body = json.dumps(result) if isinstance(result, dict) else result.model_dump_json()
        if len(reports) == 1 and path.endswith("/result"):
            body = "{}"  # 模拟已成功提交数据库，返回途中的 ACK 被替换。
        with io.BytesIO(body.encode()) as response:
            response.getcode = lambda: 200
            yield response

    monkeypatch.setattr(client, "_open", transport)
    monkeypatch.setattr(main, "start_background_heartbeat", Mock(return_value=(Mock(), Mock())))
    client.register("fixture", PLATFORM.capabilities, PLATFORM.platform)
    try:
        yield client, reports
    finally:
        client.close()


def test_lost_ack_between_agent_and_controller_never_reapplies_config(node, db, monkeypatch):
    client, reports = node
    runner = Mock(return_value={"returncode": 0, "stdout": "", "stderr": ""})
    monkeypatch.setattr(system, "detect_service_manager", lambda _: DirectWgQuickManager(runner))
    task = models.AgentTask(node_id=1, type="wireguard.apply_config", payload={
        "interface_name": "wg0", "config": "[Interface]\nPrivateKey = test-fixture\n",
    })
    db.add(task)
    db.commit()
    main.run_once(client, client.config, PLATFORM)
    db.refresh(task)
    assert task.status == "succeeded"
    first_finish = task.finished_at
    assert list(client.pending_task_reports) == [task.id]
    assert (Path(client.config.wireguard_dir) / "wg0.conf").read_text() == task.payload["config"]
    main.run_once(client, client.config, PLATFORM)
    db.refresh(task)
    assert task.finished_at == first_finish and task.status == "succeeded"
    assert not client.pending_task_reports
    assert len(reports) == 2 and reports[0] == reports[1]
    config_path = str(Path(client.config.wireguard_dir) / "wg0.conf")
    assert [c.args[0] for c in runner.call_args_list] == [
        ["wg-quick", "down", config_path], ["wg-quick", "up", config_path],
    ]
    assert not (Path(client.config.wireguard_dir) / "wg0.conf.link42-backup").exists()


def test_controller_records_dry_run_as_failed_and_never_deploys(node, db, monkeypatch):
    client, reports = node
    client.config.dry_run = True
    runner = Mock(side_effect=AssertionError("dry-run must not run commands"))
    monkeypatch.setattr(system, "detect_service_manager", lambda _: DirectWgQuickManager(runner))
    task = models.AgentTask(node_id=1, type="wireguard.apply_config", payload={
        "interface_name": "wg0", "config": "[Interface]\nPrivateKey = test-fixture\n",
    })
    db.add(task)
    db.commit()
    main.run_once(client, client.config, PLATFORM)
    client.retry_task_reports()
    db.refresh(task)
    assert not client.pending_task_reports and reports[0] == reports[1]
    assert task.status == "failed" and task.result["error_code"] == "dry_run"
    assert "test-fixture" not in str(task.result)
    assert not Path(client.config.wireguard_dir).exists()
    runner.assert_not_called()


def test_same_version_restart_receipt_unblocks_queue_without_an_extra_claim(node, db, monkeypatch, tmp_path):
    client, reports = node
    controller_node = db.get(models.Node, 1)
    assert controller_node.agent_protocol_version == AGENT_PROTOCOL_VERSION == 1
    controller_node.agent_update_status = "queued"
    identity = {"target_version": AGENT_VERSION, "upgrade_id": "ba" * 16}
    release = prepare_upgrade_release(db, tmp_path, monkeypatch, AGENT_VERSION)
    upgrade = models.AgentTask(
        node_id=1, type="agent.self_upgrade",
        payload={**release, **identity, "force": True, "current_version": AGENT_VERSION},
    )
    following = models.AgentTask(node_id=1, type="wireguard.status", payload={"interface_name": "wg0"})
    db.add_all([upgrade, following])
    db.commit()
    execute = Mock(return_value={"target_version": AGENT_VERSION, "status": "staged"})
    monkeypatch.setattr(main, "execute_task", execute)
    main.run_once(client, client.config, PLATFORM)
    execute.assert_called_once()
    assert reports[0][0] == upgrade.id and list(client.pending_task_reports) == [upgrade.id]
    client.retry_task_reports()
    assert not client.pending_task_reports
    monkeypatch.setattr(main, "read_upgrade_receipt", lambda: {**identity, "status": "restarting"})
    main.send_heartbeat(client, PLATFORM)
    assert controller_node.agent_update_status == "restarting"
    assert not client.poll_tasks(PLATFORM.capabilities, PLATFORM.platform)
    monkeypatch.setattr(main, "read_upgrade_receipt", lambda: {**identity, "status": "healthy"})
    main.send_heartbeat(client, PLATFORM)
    assert controller_node.agent_update_status == "ok"
    assert [row["id"] for row in client.poll_tasks(PLATFORM.capabilities, PLATFORM.platform)] == [following.id]


def test_node_source_is_python_39_syntax_and_uses_only_bundled_dependencies():
    """语法和导入边界检查不执行源码，不代替目标平台运行验证。"""

    import sys

    root = Path(__file__).resolve().parents[1]
    directories = [root / name for name in ("apps/agent/link42_agent", "packages/link42_common", "packages/link42_wireguard")]
    allowed = sys.stdlib_module_names | {path.name for path in directories}
    for directory in directories:
        for path in directory.rglob("*.py"):
            if path.name == "security.py":
                # 主控专用密码散列模块，禁止节点运行时依赖。
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path), feature_version=(3, 9))
            for item in ast.walk(tree):
                if isinstance(item, ast.ImportFrom) and not item.level:
                    assert item.module and item.module != "link42_common.security"
                    assert item.module.split(".")[0] in allowed, path
                if isinstance(item, ast.Import):
                    for alias in item.names:
                        assert alias.name.split(".")[0] in allowed and alias.name != "link42_common.security", path
