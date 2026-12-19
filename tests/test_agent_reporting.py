"""不连接真实控制器或执行节点命令，覆盖 Agent 上报、重试和日志。"""
from __future__ import annotations

from contextlib import contextmanager
import json
from unittest.mock import Mock

import pytest

from link42_agent import main
from link42_agent.client import AgentClient, AgentConnectionError, AgentHttpError
from link42_agent.config import AgentConfig
from link42_api.http_security import AGENT_BODY_LIMIT
from link42_api import main as controller


@pytest.fixture()
def client(monkeypatch):
    current = AgentClient(AgentConfig("http://controller", 1, "token"))
    current.sent = []

    @contextmanager
    def fake_open(request, timeout):
        current.sent.append(request.data)
        response = Mock()
        response.getcode.return_value = 200
        response.read.side_effect = [b'{"status":"recorded"}', b""]
        yield response

    monkeypatch.setattr(current, "_open", fake_open)
    return current


def test_report_size_is_measured_as_utf8(client):
    result = {"content": "测试" * 120_000}
    client.report_task(1, "succeeded", result)
    assert len(client.sent) == 1
    assert len(client.sent[0]) < AGENT_BODY_LIMIT
    assert json.loads(client.sent[0])["result"] == result


@pytest.mark.parametrize("result", [
    {"content": "X" * AGENT_BODY_LIMIT},
    {"content": set()},
    {"content": float("inf")},
    {"content": ["line"] * 2001},
    {"content": "\ud800"},
], ids=["large", "unsupported", "not-finite", "too-many-items", "invalid-utf8"])
def test_unreportable_result_sends_a_small_terminal_report(client, result):
    client.report_task(1, "succeeded", result)
    assert len(client.sent) == 1
    assert len(client.sent[0]) < 1024
    payload = json.loads(client.sent[0])
    assert payload["status"] == "failed"
    assert payload["result"]["execution_status"] == "succeeded"
    assert payload["result"]["error"]
    assert "content" not in payload["result"]
    controller.validate_agent_result_json(payload["result"])
    assert not client.pending_task_reports


@pytest.mark.parametrize("status", [413, 422])
def test_rejected_result_retries_only_small_report_after_disconnect(client, status):
    client._post_json = Mock(side_effect=[
        AgentHttpError(status, "/result", "private body"),
        AgentConnectionError("controller", "/result", "offline"),
        {},
    ])
    with pytest.raises(AgentConnectionError):
        client.report_task(42, "succeeded", {"content": "large"})
    pending = client.pending_task_reports[42]
    assert pending["status"] == "failed"
    assert pending["result"]["execution_status"] == "succeeded"
    assert "private body" not in str(pending)
    client.retry_task_reports()
    assert not client.pending_task_reports
    assert client._post_json.call_count == 3
    assert client._post_json.call_args_list[1] == client._post_json.call_args_list[2]


@pytest.mark.parametrize("status,expected_posts", [(413, 2), (422, 2), (409, 1), (404, 1)])
def test_repeated_permanent_rejection_does_not_block_future_tasks(client, status, expected_posts):
    client._post_json = Mock(side_effect=AgentHttpError(status, "/result", "rejected"))
    with pytest.raises(AgentHttpError):
        client.report_task(42, "failed", {"error": "error"})
    assert client._post_json.call_count == expected_posts
    assert not client.pending_task_reports


def test_transient_error_retries_original_success(client):
    client._post_json = Mock(side_effect=[AgentHttpError(429, "/result", "busy"), {}])
    with pytest.raises(AgentHttpError):
        client.report_task(42, "succeeded", {"applied": True})
    client.retry_task_reports()
    assert client._post_json.call_args_list[0] == client._post_json.call_args_list[1]
    assert not client.pending_task_reports


@pytest.mark.parametrize("detail", [
    'PrivateKey = secret-sample\nPresharedKey = secret-sample',
    """{"password": "contains spaces and secret-sample", 'agent_token': 'secret-sample'}""",
    'Authorization: Bearer secret-sample',
    'failed to process l42agent_secret-sample',
    'Private_Key_Value="secret-sample"',
    'token = "cut off secret-sample',
])
def test_error_summary_hides_credentials_in_logs_and_reports(detail):
    for scrub in (main.scrub_text_for_log, controller.scrub_text_for_log, main.truncate_task_error):
        assert "secret-sample" not in scrub(detail)
    assert "secret-sample" not in str(main.summarize_task_result({"error": detail, "changed": detail}))
    assert "secret-sample" not in str(controller.summarize_task_payload({"target": {"key": detail}}))


def test_failed_task_does_not_append_unsanitized_traceback(monkeypatch):
    client = Mock()
    client.pending_task_reports = {}
    client.poll_tasks.return_value = [{"id": 1, "type": "test", "payload": {}}]
    client.poll_link_monitors.return_value = []
    exception = Mock()
    error = Mock()
    monkeypatch.setattr(main.logger, "exception", exception)
    monkeypatch.setattr(main.logger, "error", error)
    monkeypatch.setattr(main, "execute_task", Mock(side_effect=RuntimeError("PrivateKey = secret-sample")))
    main.run_once(client, "/tmp", main.AgentSnapshot([], {}))
    exception.assert_not_called()
    error.assert_called_once()
    assert "secret-sample" not in str(error.call_args)
    assert "secret-sample" not in str(client.report_task.call_args)
    assert "RuntimeError" in client.report_task.call_args.args[2]["traceback"]


def test_idle_cycle_skips_thread_and_install_refreshes_capabilities(monkeypatch):
    client = Mock()
    client.pending_task_reports = {}
    client.poll_tasks.side_effect = [[], [{"id": 3, "type": "middleware.install"}], []]
    client.poll_link_monitors.side_effect = [[], [], [{"id": 7, "target_host": "example.test"}]]
    heartbeats = Mock(return_value=(Mock(), Mock()))
    reset = Mock()
    monkeypatch.setattr(main, "start_background_heartbeat", heartbeats)
    monkeypatch.setattr(main, "reset_snapshot_cache", reset)
    monkeypatch.setattr(main, "execute_task", Mock(return_value={"applied": True}))
    monkeypatch.setattr(main, "probe_link_monitors", Mock(return_value=[]))
    snapshot = main.AgentSnapshot([], {})
    main.run_once(client, "/tmp", snapshot)
    heartbeats.assert_not_called()
    main.run_once(client, "/tmp", snapshot)
    reset.assert_called_once()
    main.run_once(client, "/tmp", snapshot)
    assert heartbeats.call_count == 2
    assert heartbeats.return_value[0].set.call_count == 2


def test_port_inventory_large_result_stays_reportable(client, monkeypatch):
    """模拟满额的已有记录，验证结构上限先于字节上限生效。"""

    from link42_agent.plugins import port_inventory
    from link42_agent.plugins.base import AgentPluginContext

    records = [
        dict(protocol="TCP", port=index, source="scan", purpose="", detected_pid="0",
             detected_source="socket", detected_process="test")
        for index in range(1, 2001)
    ]
    monkeypatch.setattr(port_inventory, "scan_ports", lambda *_: records)
    context = AgentPluginContext(config=AgentConfig("http://unused", 1, "test"), platform={})
    result = port_inventory.PortInventoryAgentPlugin().execute("scan", {"range_start": 1, "range_end": 2000}, context)
    client.report_task(1, "succeeded", result)
    payload = json.loads(client.sent[0])
    assert payload["status"] == "succeeded"
    assert payload["result"]["truncated"] is True
    assert payload["result"]["ports"] == records[:1249]


def test_report_list_accounts_for_multibyte_text_escapes_metadata_and_commas():
    from link42_common.agent_protocol import bounded_list_result

    rows = [{"file": "配置\n"}, {"file": '"abc"'}]
    expected = {"version": "主控", "files": rows, "partial": False}
    length = len(json.dumps(expected, ensure_ascii=False, separators=(",", ":")).encode())
    result = bounded_list_result("files", rows, metadata={"version": "主控"}, max_bytes=length)
    assert result == expected
    small = bounded_list_result("files", rows, metadata={"version": "主控"}, max_bytes=length - 1)
    assert small == {**expected, "files": rows[:1], "partial": True}


def test_invalid_report_rows_do_not_exhaust_later_budget():
    from link42_common.agent_protocol import bounded_list_result, validate_agent_result_json

    rows = [None, {"x": float("nan")}, {"x": ["large"] * 2001}, {"ok": True}]
    result = bounded_list_result("files", rows)
    assert result == {"partial": True, "files": [{"ok": True}]}
    validate_agent_result_json(result)
