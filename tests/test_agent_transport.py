"""Verify Agent polling and keep-alive against a local TLS endpoint."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address
import select
import ssl
import threading
from unittest.mock import Mock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
import pytest

from link42_agent import main
from link42_agent.client import AgentClient, AgentConnectionError, AgentHttpError
from link42_agent.config import AgentConfig


@pytest.fixture
def controller(tmp_path, monkeypatch):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ip_address("127.0.0.1"))]), False)
        .sign(key, hashes.SHA256())
    )
    pem = serialization.Encoding.PEM
    certfile = tmp_path / "cert.pem"
    keyfile = tmp_path / "key.pem"
    certfile.write_bytes(cert.public_bytes(pem))
    keyfile.write_bytes(key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile, keyfile)
    monkeypatch.setenv("SSL_CERT_FILE", str(certfile))
    monkeypatch.setenv("no_proxy", "127.0.0.1")

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            self.server.calls.append((self.path, self.client_address))
            if self.path == "/drop" or getattr(self.server, "drop_next", False):
                self.server.drop_next = False
                self.close_connection = True
                return
            if self.path == "/slow":
                self.server.started.set()
                self.server.release.wait(3)
            body = {
                "/api/agent/register": b'{"status":"registered"}',
                "/api/agent/heartbeat": b'{"status":"ok"}',
                "/api/agent/tasks/poll": b'{"tasks":[]}',
                "/api/agent/link-monitors/poll": b'{"monitors":[]}',
            }.get(self.path, b'{"status":"recorded"}')
            self.send_response(403 if self.path == "/denied" else 200)
            if self.path == "/close":
                self.send_header("Connection", "close")
            if self.path in {"/idle-close", "/truncated"}:
                self.close_connection = True
            self.send_header("Content-Length", str(len(body) + (1 if self.path == "/truncated" else 0)))
            self.end_headers()
            self.wfile.write(body)

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        server.calls = []
        server.started = threading.Event()
        server.release = threading.Event()
        thread = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        thread.start()
        client = AgentClient(AgentConfig(f"https://127.0.0.1:{server.server_port}", 1, "token"))
        try:
            yield server, client
        finally:
            server.release.set()
            client.close()
            server.shutdown()
            thread.join()


def test_tls_reuse_reconnect_and_no_post_replay(controller, monkeypatch):
    server, client = controller
    monkeypatch.setattr(ssl, "create_default_context", lambda: pytest.fail("reloaded CA bundle"))
    client.register("node")
    main.run_once(client, client.config, main.AgentSnapshot([], {}))
    client._post_json("/close", {})
    client.poll_tasks()
    assert [path for path, _ in server.calls] == [
        "/api/agent/register", "/api/agent/tasks/poll", "/api/agent/link-monitors/poll",
        "/close", "/api/agent/tasks/poll",
    ]
    assert len({addr for _, addr in server.calls[:4]}) == 1
    assert server.calls[4][1] != server.calls[3][1]
    with pytest.raises(AgentConnectionError):
        client._post_json("/drop", {})
    assert sum(path == "/drop" for path, _ in server.calls) == 1
    with pytest.raises(AgentHttpError) as caught:
        client._post_json("/denied", {})
    assert caught.value.status_code == 403
    assert client.poll_tasks() == []


def test_heartbeat_does_not_block_on_inflight_request(controller):
    server, client = controller
    with ThreadPoolExecutor(max_workers=1) as pool:
        slow = pool.submit(client._post_json, "/slow", {})
        try:
            assert server.started.wait(2)
            client.heartbeat()
            assert not slow.done()
            assert server.calls[0][1] != server.calls[1][1]
        finally:
            server.release.set()
        slow.result()


def test_idle_disconnect_and_incomplete_response(controller):
    server, client = controller
    client._post_json("/idle-close", {})
    sock = client._idle_connection.sock
    assert select.select([sock], [], [], 2)[0]
    client.heartbeat()
    assert server.calls[0][1] != server.calls[1][1]
    assert client._idle_connection.sock.gettimeout() == client.config.heartbeat_timeout
    client.poll_tasks()
    assert client._idle_connection.sock.gettimeout() == client.config.http_timeout
    with pytest.raises(AgentConnectionError):
        client._post_json("/truncated", {})
    assert client._idle_connection is None


def test_registration_on_change_and_recovery(monkeypatch):
    config = AgentConfig("https://controller", 1, "token")
    client = Mock()
    client.pending_task_reports = {}
    client.poll_tasks.side_effect = [[], [], [], [], AgentConnectionError("controller", "poll", "offline"), []]
    client.poll_link_monitors.return_value = []
    monkeypatch.setattr(main, "load_config_from_env", lambda: config)
    monkeypatch.setattr(main, "AgentClient", lambda config: client)
    monkeypatch.setattr(main, "get_hostname", Mock(side_effect=["a", "a", "b", "b", "b", "b"]))
    old = main.AgentSnapshot(["wireguard"], {})
    new = main.AgentSnapshot(["wireguard", "bird"], {})
    monkeypatch.setattr(main, "cached_agent_snapshot", Mock(side_effect=[old, old, old, new, new, new]))
    monkeypatch.setattr(main, "sleep_with_jitter", Mock(side_effect=[None] * 5 + [KeyboardInterrupt]))
    with pytest.raises(KeyboardInterrupt):
        main.main()
    assert [call.args for call in client.register.call_args_list] == [
        ("a", old.capabilities, {}), ("b", old.capabilities, {}),
        ("b", new.capabilities, {}), ("b", new.capabilities, {}),
    ]
    assert client.poll_tasks.call_count == 6
    client.heartbeat.assert_not_called()


def test_pending_report_keeps_heartbeat_without_claiming_tasks():
    client = Mock()
    client.pending_task_reports = {1: {}}
    client.poll_link_monitors.return_value = []
    main.run_once(client, AgentConfig("https://controller", 1, "token"), main.AgentSnapshot([], {}))
    client.retry_task_reports.assert_called_once()
    client.heartbeat.assert_called_once_with([], {})
    client.poll_tasks.assert_not_called()


def test_proxy_uses_cached_context_and_preserves_http_errors(monkeypatch):
    from urllib import error, request
    import io

    monkeypatch.setattr(request, "getproxies", lambda: {"https": "http://proxy:8080"})
    monkeypatch.setattr(request, "proxy_bypass", lambda host: False)
    seen = []

    def opener(context):
        seen.append(context)

        return Mock(open=denied)

    def denied(req, timeout):
        raise error.HTTPError(req.full_url, 403, "denied", {}, io.BytesIO(b"blocked"))

    monkeypatch.setattr("link42_agent.client.controller_opener", opener)
    client = AgentClient(AgentConfig("https://controller", 1, "token"))
    for _ in range(2):
        with pytest.raises(AgentHttpError) as caught:
            client.heartbeat()
        assert (caught.value.status_code, caught.value.body) == (403, "blocked")
    assert seen[0] is seen[1] and seen[0].check_hostname


def test_unconfirmed_report_is_retried_after_disconnect(controller):
    server, client = controller
    client.report_task(42, "succeeded", {})
    assert not client.pending_task_reports
    server.calls.clear()
    server.drop_next = True
    with pytest.raises(AgentConnectionError):
        client.report_task(43, "succeeded", {})
    assert list(client.pending_task_reports) == [43]
    assert len(server.calls) == 1
    client.retry_task_reports()
    assert not client.pending_task_reports
    assert [path for path, _ in server.calls] == ["/api/agent/tasks/43/result"] * 2
