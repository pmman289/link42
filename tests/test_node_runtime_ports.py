"""只解析测试构造的本机端口记录，不调用系统工具或访问任何网络。"""

import os
from unittest.mock import Mock

import pytest

from link42_agent.config import AgentConfig
from link42_agent.plugins import port_inventory as ports
from link42_agent.plugins.base import AgentPluginContext


@pytest.fixture
def context(monkeypatch, tmp_path):
    monkeypatch.setattr(ports.shutil, "which", lambda _: None)
    monkeypatch.setattr(ports, "run_command", Mock(side_effect=AssertionError("unexpected command")))
    return AgentPluginContext(AgentConfig("http://unused", 1, "test", wireguard_dir=str(tmp_path)), {})


def respond(monkeypatch, results):
    def run(command, allow_failure):
        assert allow_failure
        return results[command[0]]

    monkeypatch.setattr(ports.shutil, "which", lambda name: name if name in results else None)
    mock = Mock(side_effect=run)
    monkeypatch.setattr(ports, "run_command", mock)
    return mock


def scan(context, start=1, end=65535):
    return ports.PortInventoryAgentPlugin().execute("scan", {"range_start": start, "range_end": end}, context)


def ok(stdout="", *, truncated=False):
    return {"returncode": 0, "stdout": stdout, "truncated": truncated}


@pytest.mark.parametrize("start,end", [
    (True, 123), (1, False), (1.0, 3), (1, "100"), ("1", 20), (0, 100), (1, 65536), (10, 9),
    (1, None), (None, 2), ([], {}), ("９", 10),
])
def test_reject_invalid_ranges_before_any_device_access(context, start, end):
    with pytest.raises(ValueError, match="range"):
        scan(context, start, end)


def test_listeners_absent_is_not_a_free_port_report(context, tmp_path):
    plugin = ports.PortInventoryAgentPlugin()
    with pytest.raises(ValueError, match="unsupported"):
        plugin.execute("unexpected", {}, context)
    assert plugin.detect(context)["available"] is True
    (tmp_path / "wg.conf").write_text("[Interface]\nListenPort=51990\n")
    report = scan(context)
    assert report["partial"] is True and not report["truncated"]
    assert [entry["port"] for entry in report["ports"]] == [51990]
    context.config.wireguard_dir = str(tmp_path / "missing")
    assert not plugin.detect(context)["available"]
    report = scan(context)
    assert not report["ports"] and report["partial"]


@pytest.mark.parametrize("raw", ["*", "0", "*:65536", "*:1_00", "*:００", "*:²", "*:-1", "*:" + "8" * 8000],
                         ids=["none", "bare", "range", "separator", "unicode", "superscript", "sign", "oversized"])
def test_invalid_port_suffixes_never_become_ports(raw):
    assert ports.port_from_address(raw) is None


def test_protocol_address_and_process_names_are_parsed_in_the_correct_columns(context, monkeypatch):
    ss = """
tcp LISTEN 0 1024 127.0.0.1:80 198.51.100.1:4567 users:(("ignore:4567",pid=11,fd=4))
udp UNCONN 0 0 [fe80::a%eth0]:4567 [::]:* users:(("dns",pid=22,fd=7))
tcp LISTEN 0 128 [::]:4567 [::]:*
tcp LISTEN 0 128 *:4567 *:* users:(("http",pid=42,fd=9))
udp UNCONN 0 0 0.0.0.0:4567 0.0.0.0:*
tcp-bad LISTEN 0 0 *:4568 *:*
"""
    run = respond(monkeypatch, {"ss": ok(ss), "netstat": ok()})
    report = scan(context, 4567, 4568)
    assert not report["partial"] and not report["truncated"]
    assert [(x["protocol"], x["detected_process"], x["detected_pid"]) for x in report["ports"]] == [
        ("TCP", "http", "42"), ("UDP", "dns", "22"),
    ]
    run.assert_called_once_with(["ss", "-H", "-lntup"], allow_failure=True)


@pytest.mark.parametrize("ss", [
    {"returncode": 1}, ok("tcp broken"), ok("tcp LISTEN 0 128 *:3", truncated=True),
])
def test_netstat_replaces_failed_or_incomplete_socket_output(context, monkeypatch, ss):
    netstat = """
Proto Recv-Q Send-Q Local Address          Foreign Address       State       PID/Program name
tcp6 0 0 :::65535 :::* LISTEN 23/main
udp6 0 0 :::1 :::* -
tcp  0 0 0.0.0.0:443 0.0.0.0:* LISTEN
udp  0 0 127.0.0.1:53 0.0.0.0:* 77/dns
"""
    respond(monkeypatch, {"ss": ss, "netstat": ok(netstat)})
    report = scan(context)
    assert not report["partial"]
    assert [(x["protocol"], x["port"], x["detected_process"]) for x in report["ports"]] == [
        ("UDP", 1, None), ("UDP", 53, "dns"), ("TCP", 443, None), ("TCP", 65535, "main"),
    ]


def test_partial_inputs_only_include_whole_observations(context, monkeypatch):
    respond(monkeypatch, {
        "netstat": ok("udp 0 0 :::119 ::* 3/server\ntcp 0 0 127.0.0.1:22", truncated=True),
        "wg": ok("wg0 52000\nwg1 5200", truncated=True),
        "uci": {"returncode": 1, "stdout": "secret"},
    })
    result = scan(context)
    assert result["partial"] and "secret" not in str(result)
    assert [row["port"] for row in result["ports"]] == [119, 52000]


def test_only_verified_wireguard_uci_interfaces_and_runtime_are_returned(context, monkeypatch):
    uci = """
network.lan=interface
network.lan.proto='static'
network.lan.listen_port='51820'
network.notdev=wireguard_wg
network.notdev.proto='wireguard'
network.notdev.listen_port='51821'
network.wg=interface
network.wg.proto='wireguard'
network.wg.private_key='sensitive'
network.wg.listen_port='51820'
network.@interface[0].listen_port=51821
network.@interface[0]=interface
network.@interface[0].proto="wireguard"
"""
    respond(monkeypatch, {"netstat": ok(), "uci": ok(uci), "wg": ok("wg 51820\nwg2 0\nwg3 52000\n")})
    result = scan(context, 51820, 51821)
    assert not result["partial"] and "sensitive" not in str(result)
    assert [row["detected_source"] for row in result["ports"]] == [
        "uci:network.wg.listen_port", "wg:wg", "uci:network.@interface[0].listen_port",
    ]


@pytest.mark.parametrize("tool", ["wg", "uci"])
@pytest.mark.parametrize("bad", [True, False])
def test_unreadable_and_invalid_wireguard_reports_are_incomplete(context, monkeypatch, tool, bad):
    huge = "2" * 5000
    text = f"wg {huge}\n" if tool == "wg" else (
        f"network.wg=interface\nnetwork.wg.proto='wireguard'\nnetwork.wg.listen_port='{huge}'"
    )
    respond(monkeypatch, {"ss": ok(), tool: ok(text) if bad else {"returncode": 124}})
    result = scan(context)
    assert result["partial"] and not result["ports"]


def test_wg_quick_uses_interface_section_and_reads_safely(context, tmp_path, monkeypatch):
    respond(monkeypatch, {"ss": ok()})
    valid = tmp_path / "good.conf"
    valid.write_text("\ufeff[Interface] # comment\nlistenPort = 3001  # service\n[Peer]\nListenPort=3002\n")
    result = scan(context)
    assert not result["partial"]
    assert [(row["port"], row["detected_source"]) for row in result["ports"]] == [(3001, str(valid))]
    (tmp_path / "long.conf").write_text("[Interface]\nListenPort=" + "1" * 5000)
    (tmp_path / "bad.conf").write_bytes(b"\xff")
    (tmp_path / "oversized.conf").write_bytes(b"X" * (ports.WIREGUARD_CONFIG_MAX_BYTES + 1))
    (tmp_path / "symbol.conf").symlink_to(valid)
    if hasattr(os, "mkfifo"):
        os.mkfifo(tmp_path / "special.conf")
    result = scan(context)
    assert result["partial"] and [item["port"] for item in result["ports"]] == [3001]
    (tmp_path / "linked").symlink_to(tmp_path, target_is_directory=True)
    linked = ports.scan_wg_quick_config_ports(1, 65535, str(tmp_path / "linked"))
    assert not linked and linked.partial
