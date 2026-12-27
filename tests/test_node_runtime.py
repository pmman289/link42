"""协议 v1 的节点故障场景。HTTP 和命令边界全部使用内存替身。"""
from __future__ import annotations

from contextlib import contextmanager
import io
import json
import signal
import threading
from unittest.mock import Mock, call
from urllib import error, request

import pytest

from link42_agent import client as transport, controller_http, link_monitor, main, runtime
from link42_agent.client import AgentClient, AgentConnectionError, AgentHttpError
from link42_agent.commands import subprocess_env
from link42_agent.config import AgentConfig, load_config_from_env
from link42_agent.link_monitor import sanitize_error
from link42_agent.protocol import MONITOR_POLL, TASK_POLL, decode_response, prepare_tasks
from link42_common.agent_protocol import AGENT_TASK_PAYLOAD_LIMIT
from link42_common.diagnostics import scrub_text_for_log


@pytest.fixture()
def client(monkeypatch):
    monkeypatch.setattr(request, "getproxies", dict)
    client = AgentClient(AgentConfig("http://controller.test", 11, "credential-fixture"))
    yield client
    client.close()


class Response(io.BytesIO):
    length = 0
    will_close = False

    def __init__(self, data, code=200):
        super().__init__(data)
        self.code = code

    def isclosed(self):
        return self.tell() == len(self.getvalue())

    def getcode(self):
        return self.code


@pytest.mark.parametrize("path,body", [
    ("/api/agent/register", '{"status":"ok"}'),
    ("/api/agent/heartbeat", "null"),
    ("/api/agent/tasks/12/result", ""),
    ("/api/agent/tasks/12/result", '{"status":"ok"}'),
    ("/api/agent/tasks/12/result", '{"status":"failed","status":"recorded"}'),
    ("/api/agent/link-monitors/result", "{}"),
    (TASK_POLL, '{"tasks":false}'),
    (TASK_POLL, '{"tasks":[{"id":1,"id":2}]}'),
    (TASK_POLL, '{"tasks":[true,false,1,2,3,4]}'),
    (TASK_POLL, '{"tasks":[NaN]}'),
    (TASK_POLL, '{"tasks":[1e999]}'),
    (TASK_POLL, '{"tasks":[' + "1" * 129 + "]}"),
    (MONITOR_POLL, '{"monitors":{}}'),
    (MONITOR_POLL, '{"monitors":' + json.dumps([None] * 11) + "}"),
])
def test_invalid_controller_response_is_never_an_acknowledgement(path, body):
    with pytest.raises(ValueError):
        decode_response(path, body)


def test_missing_ack_keeps_the_original_result_and_pauses_claims(client, monkeypatch):
    calls = []
    responses = iter((
        b"{}", b'{"status":"pending"}',
        b'{"status":"ok"}', b'{"monitors":[]}',
        b'{"status":"recorded"}', b'{"tasks":[]}', b'{"monitors":[]}',
    ))

    @contextmanager
    def receive(req, timeout):
        calls.append((req.selector, json.loads(req.data)))
        with Response(next(responses)) as reply:
            yield reply

    monkeypatch.setattr(client, "_open", receive)
    execute = Mock(return_value={"changed": True})
    monkeypatch.setattr(main, "execute_task", execute)
    snapshot = main.AgentSnapshot([], {})
    main.run_claimed_tasks(client, client.config, [{"id": 42, "type": "wireguard.apply_config"}])
    assert list(client.pending_task_reports) == [42]
    main.run_once(client, client.config, snapshot)
    assert list(client.pending_task_reports) == [42]
    assert [path for path, _ in calls[2:]] == ["/api/agent/heartbeat", MONITOR_POLL]
    main.run_once(client, client.config, snapshot)
    assert not client.pending_task_reports
    assert calls[0] == calls[1] == calls[4]
    assert calls[0][1]["status"] == "succeeded"
    assert calls[0][1]["result"] == {"changed": True}
    assert [path for path, _ in calls[5:]] == [TASK_POLL, MONITOR_POLL]
    execute.assert_called_once()


def test_invalid_tasks_are_isolated_without_running_duplicate_ids(client, monkeypatch):
    rows = [
        {"id": 1, "type": "wireguard.apply_config"}, {"id": 1, "type": "wireguard.delete_config"},
        {"id": 2, "type": "wireguard.status", "payload": "not an object"},
        {"id": 3, "type": "unsafe\nname"}, {"id": 4, "type": "wireguard.status"},
    ]
    execute = Mock(return_value={"ok": True})
    report = Mock()
    monkeypatch.setattr(main, "execute_task", execute)
    monkeypatch.setattr(client, "report_task", report)
    assert not main.run_claimed_tasks(client, client.config, rows)
    execute.assert_called_once_with(rows[-1], client.config)
    assert [(entry.args[0], entry.args[1]) for entry in report.call_args_list] == [
        (1, "failed"), (2, "failed"), (3, "failed"), (4, "succeeded"),
    ]
    assert all(entry.args[2]["error_code"] == "invalid_task" for entry in report.call_args_list[:3])


def test_task_id_and_payload_must_fit_the_protocol():
    rows = [None, {}, *({"id": value} for value in [True, False, 0, -1, 2**63, 1.0, "1"])]
    batch = prepare_tasks([*rows, {"id": 2, "type": "a", "payload": {"text": "x" * AGENT_TASK_PAYLOAD_LIMIT}},
                           {"id": 3, "type": "a", "payload": {"text": "\ud800"}}])
    assert batch.missing_id == len(rows)
    assert not batch.accepted
    assert list(batch.rejected) == [2, 3]


@pytest.mark.parametrize("unavailable", [False, True])
def test_mixed_legacy_batch_waits_for_normal_tasks_before_staging(client, monkeypatch, unavailable):
    upgrade = {"id": 7, "type": "agent.self_upgrade"}
    status = {"id": 8, "type": "wireguard.status"}
    execute = Mock(return_value={"changed": True})
    monkeypatch.setattr(main, "execute_task", execute)
    monkeypatch.setattr(main, "reset_snapshot_cache", Mock())
    failed = AgentConnectionError("", "", "offline")
    post = Mock(side_effect=[failed if unavailable else {}, {}])
    monkeypatch.setattr(client, "_post_json", post)
    assert main.run_claimed_tasks(client, client.config, [upgrade, status]) is (not unavailable)
    assert execute.call_args_list[0] == call(status, client.config)
    second_report = post.call_args_list[1].args[1]
    if unavailable:
        execute.assert_called_once()
        assert list(client.pending_task_reports) == [8]
        assert second_report["result"]["error_code"] == "upgrade_busy"
    else:
        assert execute.call_args_list[1] == call(upgrade, client.config)
        assert second_report["status"] == "succeeded"


def test_two_upgrades_are_both_rejected(client, monkeypatch):
    execute = Mock()
    report = Mock()
    monkeypatch.setattr(main, "execute_task", execute)
    monkeypatch.setattr(client, "report_task", report)
    rows = [{"id": task_id, "type": "agent.self_upgrade"} for task_id in [1, 2]]
    assert not main.run_claimed_tasks(client, client.config, rows)
    execute.assert_not_called()
    assert [item.args[0] for item in report.call_args_list] == [1, 2]
    assert all(item.args[2]["error_code"] == "upgrade_busy" for item in report.call_args_list)


@pytest.mark.parametrize("action", [
    "wireguard.apply_config", "wireguard.delete_config", "gre.stop_interface",
    "node_plugin.bird.validate", "node_plugin.bird.apply_many", "agent.self_upgrade",
])
def test_dry_run_does_not_confirm_or_leak_a_deployment(client, monkeypatch, action):
    client.config.dry_run = True
    execute = Mock(return_value={"changed": True, "content": "sensitive-fixture"})
    monkeypatch.setattr(main, "execute_task", execute)
    report = Mock()
    monkeypatch.setattr(client, "report_task", report)
    assert not main.run_claimed_tasks(client, client.config, [{"id": 7, "type": action}])
    task_id, status, result = report.call_args.args
    assert (task_id, status) == (7, "failed")
    assert result["error_code"] == "dry_run"
    assert result["dry_run"] is True and result["changed"] is False
    assert "sensitive-fixture" not in str(result)


def test_read_only_result_still_succeeds_in_dry_run(client, monkeypatch):
    client.config.dry_run = True
    monkeypatch.setattr(main, "execute_task", Mock(return_value={"runtime_status": "stopped"}))
    report = Mock()
    monkeypatch.setattr(client, "report_task", report)
    main.run_claimed_tasks(client, client.config, [{"id": 1, "type": "gre.status"}])
    report.assert_called_once_with(1, "succeeded", {"runtime_status": "stopped"})


def test_monitor_poll_discards_wrong_targets_without_running_commands(client, monkeypatch):
    valid = {"id": 5, "target_host": "192.0.2.1", "timeout_seconds": 1}
    rows = [
        valid, None, {**valid, "id": False}, {**valid, "id": 6, "target_host": "-x"},
        {**valid, "id": 7, "timeout_seconds": True}, {**valid, "id": 8, "timeout_seconds": 4},
        {**valid, "id": 9}, {**valid, "id": 9}, {**valid, "id": 10, "target_host": "fe80::1%../"},
    ]
    monkeypatch.setattr(client, "_post_json", Mock(return_value={"monitors": rows}))
    assert client.poll_link_monitors() == [valid]
    failed = main.failed_link_monitor_result(valid, RuntimeError("password=credential-fixture"))
    assert failed["target_host"] == valid["target_host"]
    assert "credential-fixture" not in failed["error"]
    assert len(sanitize_error("测试", 4).encode()) <= 4
    assert sanitize_error("oversized", 0) == ""


@pytest.mark.parametrize(("binary", "target"), [("ping6", "fe80::2%wg-e1"), ("ping", "fe80::2%gre4-e1")])
def test_monitor_preserves_local_device_from_poll_to_ping_and_report(client, monkeypatch, binary, target):
    row = {"id": 5, "target_host": target, "timeout_seconds": 2}
    post = Mock(side_effect=[{"monitors": [row]}, {"status": "ok"}])
    ping = Mock(return_value={"returncode": 0, "stdout": "64 bytes from fe80::2: time=3.4 ms"})
    monkeypatch.setattr(client, "_post_json", post)
    monkeypatch.setattr(link_monitor.shutil, "which", lambda name: f"/bin/{name}" if name == binary else None)
    monkeypatch.setattr(link_monitor, "run_command", ping)
    main.run_monitors(client, client.poll_link_monitors())
    ping.assert_called_once()
    command = ping.call_args.args[0]
    assert command[0] == f"/bin/{binary}" and command[-1] == target
    path, payload = post.call_args.args
    assert path == "/api/agent/link-monitors/result"
    result, = payload["results"]
    assert result["monitor_id"] == 5 and result["target_host"] == target
    assert result["success"] and result["latency_ms"] == 3.4


def test_closing_client_does_not_recache_inflight_connection(client, monkeypatch):
    conn = Mock()
    conn.getresponse.return_value = Response(b"{}")
    monkeypatch.setattr(transport.http, "HTTPConnection", Mock(return_value=conn))
    with client._open(request.Request(client.config.server_url), timeout=1) as reply:
        client.close()
        assert reply.read() == b"{}"
    conn.close.assert_called_once()
    assert client._idle_connection is None
    with pytest.raises(AgentConnectionError):
        client.poll_tasks()


def test_proxy_incomplete_ack_retries_the_same_payload(client, monkeypatch):
    client._use_proxy = True
    truncated = Response(b'{"status":"recorded"}')
    truncated.length = 1
    opener = Mock()
    opener.open.side_effect = [truncated, Response(b'{"status":"recorded"}')]
    monkeypatch.setattr(transport, "controller_opener", lambda _: opener)
    with pytest.raises(AgentConnectionError):
        client.report_task(11, "succeeded", {"ok": True})
    client.retry_task_reports()
    assert not client.pending_task_reports
    requests = opener.open.call_args_list
    assert requests[0].args[0].data == requests[1].args[0].data


def test_error_page_cannot_echo_credentials(client, monkeypatch):
    monkeypatch.setattr(client, "_open", Mock(return_value=Response(b"rejected credential-fixture\nsecond", 403)))
    with pytest.raises(AgentHttpError) as exc:
        client.heartbeat()
    assert "credential-fixture" not in str(exc.value)
    assert "\n" not in exc.value.body


def test_redirects_and_partial_asset_responses_are_rejected(monkeypatch):
    req = request.Request("https://controller.test/asset", headers={"X-Link42-Agent-Token": "credential-fixture"})
    handlers = [h for h in controller_http.controller_opener().handlers if isinstance(h, request.HTTPRedirectHandler)]
    assert len(handlers) == 1
    for code in (301, 302, 303, 307, 308):
        assert handlers[0].redirect_request(req, None, code, "", {}, "http://foreign.test/") is None
    redirect = error.HTTPError(req.full_url, 302, "redirect", {}, io.BytesIO(b"credential-fixture"))
    partial = Response(b"incomplete", 206)
    opener = Mock()
    opener.open.side_effect = [redirect, partial]
    monkeypatch.setattr(controller_http, "controller_opener", lambda: opener)
    for response in [redirect, partial]:
        with pytest.raises(RuntimeError) as exc:
            controller_http.open_controller_asset(req, timeout=1)
        assert "credential-fixture" not in str(exc.value)
        assert response.closed


def test_long_poll_intervals_preserve_heartbeats_and_support_cancellation(monkeypatch):
    assert runtime.backoff_seconds(90, 0) == 90
    assert runtime.backoff_seconds(90, 1) == 30
    assert runtime.backoff_seconds(5, 12345) == 30
    monkeypatch.setattr(runtime.time, "monotonic", lambda: 0)
    stop = Mock()
    stop.wait.return_value = False
    heartbeat = Mock(side_effect=[TimeoutError(), None, None, None])
    assert runtime.sleep_with_jitter(90, 0, stop=stop, heartbeat=heartbeat) == 90
    assert stop.wait.call_args_list == [call(20)] * 4 + [call(10)]
    assert heartbeat.call_count == 4
    stop.wait.reset_mock()
    stop.wait.return_value = True
    runtime.sleep_with_jitter(90, 0, stop=stop, heartbeat=heartbeat)
    stop.wait.assert_called_once_with(20)
    assert heartbeat.call_count == 4


def test_shutdown_handlers_notify_and_restore_without_sending_os_signals(monkeypatch):
    previous = {signal.SIGTERM: Mock(), signal.SIGINT: Mock()}
    handlers = previous.copy()

    def install(signum, handler):
        original = handlers[signum]
        handlers[signum] = handler
        return original

    monkeypatch.setattr(signal, "signal", install)
    with runtime.shutdown_event() as stop:
        assert not stop.is_set()
        handlers[signal.SIGTERM](signal.SIGTERM, None)
        assert stop.is_set()
    assert handlers == previous


def test_stop_after_claim_finishes_the_batch_and_retries_once(monkeypatch):
    stop = threading.Event()
    config = AgentConfig("http://controller", 1, "fixture")
    client = Mock()
    client.pending_task_reports = {}
    rows = [{"id": 11, "type": "wireguard.status"}, {"id": 12, "type": "gre.status"}]

    def report(task_id, status, result):
        stop.set()
        client.pending_task_reports[task_id] = result
        raise AgentConnectionError("", "", "test")

    client.poll_tasks.return_value = rows
    client.report_task.side_effect = report
    client.retry_task_reports.side_effect = client.pending_task_reports.clear
    monkeypatch.setattr(main, "AgentClient", lambda _: client)
    monkeypatch.setattr(main, "cached_agent_snapshot", lambda: main.AgentSnapshot([], {}))
    monkeypatch.setattr(main, "get_hostname", lambda: "node")
    monkeypatch.setattr(main, "read_upgrade_receipt", lambda: None)
    execute = Mock(return_value={"changed": False})
    monkeypatch.setattr(main, "execute_task", execute)
    main.run_agent(config, stop)
    assert execute.call_args_list == [call(row, config) for row in rows]
    client.poll_tasks.assert_called_once()
    client.poll_link_monitors.assert_not_called()
    client.retry_task_reports.assert_called_once()
    client.close.assert_called_once()


@pytest.mark.parametrize("url", [
    "https://example.test:", "https://[::1]suffix:50", "https://user:secret@example.test",
    "https://example.test/?", "https://example.test/#", "https://example.test/suffix", "http://a\tb",
])
def test_controller_origin_rejects_credentials_paths_and_invalid_hosts(url):
    with pytest.raises(AgentConnectionError) as exc:
        AgentClient(AgentConfig(url, 1, "secret"))
    assert "secret" not in str(exc.value)


def test_config_rejects_ambiguous_values_and_children_receive_no_credentials(monkeypatch):
    monkeypatch.setenv("LINK42_AGENT_TOKEN", "credential-fixture")
    monkeypatch.setenv("LINK42_SERVER_URL", "https://[::1]:4200/")
    monkeypatch.setenv("LINK42_NODE_ID", "11")
    monkeypatch.setenv("LINK42_AGENT_DRY_RUN", "True")
    config = load_config_from_env()
    assert config.dry_run and config.server_url == "https://[::1]:4200"
    assert "credential-fixture" not in repr(config)
    monkeypatch.setenv("LINK42_AGENT_DRY_RUN", "typo")
    with pytest.raises(ValueError, match="DRY_RUN"):
        load_config_from_env()
    monkeypatch.setenv("LINK42_AGENT_DRY_RUN", "0")
    monkeypatch.setenv("LINK42_NODE_ID", str(2**63))
    with pytest.raises(ValueError, match="NODE_ID"):
        load_config_from_env()
    monkeypatch.setenv("LINK42_DATABASE_URL", "credential-fixture")
    monkeypatch.setenv("LD_LIBRARY_PATH_ORIG", "/lib")
    monkeypatch.setenv("LD_LIBRARY_PATH", "/tmp/_MEItest")
    env = subprocess_env({"LINK42_AGENT_TOKEN": "override", "BIRD_TEST": "1"})
    assert "LINK42_AGENT_TOKEN" not in env and "LINK42_DATABASE_URL" not in env
    assert env["BIRD_TEST"] == "1" and env["LD_LIBRARY_PATH"] == "/lib"
    assert scrub_text_for_log("one\u202etwo\u2028three\ud800four") == "one two three four"
