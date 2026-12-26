"""OpenWrt UCI 缓冲区和磁盘文件的独立故障路径，所有系统命令均使用替身。"""

import json
import stat

import pytest

from link42_agent import gre, openwrt_network, service_manager
from link42_agent.client import AgentClient
from link42_agent.config import AgentConfig
from link42_common.agent_protocol import AGENT_BODY_LIMIT, validate_agent_result_json


WG = "[Interface]\nPrivateKey = fake\n"
GRE = {
    "interface_name": "gre0", "outer_local_ip": "192.0.2.1", "outer_remote_ip": "192.0.2.2",
    "routes": ["10.0.0.0/24"], "tunnel_ips": ["10.1.1.1/30"], "mtu": 1476,
}


class Commands:
    def __init__(self, path):
        self.path = path
        self.log = []
        self.pending = ""
        self.output = ""
        self.truncated = False
        self.failure = None
        self.once = None
        self.active = set()
        self.up_noop = set()
        self.snapshots = []
        self.status_error = None

    def __call__(self, command, allow_failure):
        self.log.append(command)
        stdout = ""
        if command == ["uci", "changes", "network"]:
            stdout = self.pending
        if command == ["uci", "-q", "show", "network"]:
            stdout = self.output
        if command == ["uci", "commit", "network"]:
            self.path.write_bytes(b"partially written")
            self.path.chmod(0o600)
        failed = command == self.failure or command == self.once
        if command == self.once:
            self.once = None
        if command[0] == "ifstatus":
            stdout = self.status_error or json.dumps({"up": command[1] in self.active})
        if command[0] == "ifup" and not failed and command[1] not in self.up_noop:
            self.active.add(command[1])
        if command[0] == "ifdown" and not failed:
            self.active.discard(command[1])
        if command == ["ubus", "call", "network", "reload"]:
            self.snapshots.append(self.path.read_bytes())
        if failed and not allow_failure:
            raise RuntimeError("simulated UCI failure")
        return {
            "command": command, "returncode": 1 if failed else 0, "stdout": stdout,
            "stderr": "error" if failed else "", "truncated": self.truncated and "show" in command,
        }


@pytest.fixture
def runner(tmp_path, monkeypatch):
    network = tmp_path / "network"
    network.write_bytes(b"original\r\n")
    network.chmod(0o640)
    commands = Commands(network)
    monkeypatch.setattr(service_manager, "OPENWRT_NETWORK_CONFIG", network)
    monkeypatch.setattr(gre, "OPENWRT_NETWORK_CONFIG", network)
    monkeypatch.setattr(gre, "run_command", commands)
    monkeypatch.setattr(openwrt_network.time, "sleep", lambda _: None)
    for binary in ("uci", "ifup", "ifdown"):
        monkeypatch.setattr(gre, f"{binary}_command", lambda command=binary: command)
    return commands


def apply(runner, protocol):
    if protocol == "wireguard":
        service_manager.OpenWrtUciManager(runner).apply_config("wg0", WG)
    else:
        gre.start_openwrt_gre_interface(GRE, str(runner.path.parent))


@pytest.mark.parametrize("protocol", ["wireguard", "gre"])
@pytest.mark.parametrize("case", ["pending", "failed", "truncated"])
def test_network_must_be_readable_and_free_of_pending_edits(runner, protocol, case):
    original = runner.path.stat().st_ino
    if case == "pending":
        runner.pending = "network.wan.private_key='sensitive'\n"
    elif case == "truncated":
        runner.truncated = True
    else:
        runner.failure = ["uci", "-q", "show", "network"]
        runner.output = "network.wg0.private_key='sensitive'\n"
    with pytest.raises(RuntimeError) as error:
        apply(runner, protocol)
    assert "sensitive" not in str(error.value)
    assert runner.path.stat().st_ino == original
    assert not any({"delete", "commit", "set", "ifdown"}.intersection(command) for command in runner.log)
    if case == "pending":
        assert ["uci", "revert", "network"] not in runner.log
    assert not (runner.path.parent / "gre0.json").exists()


@pytest.mark.parametrize("protocol", ["wireguard", "gre"])
@pytest.mark.parametrize("phase", ["commit", "ifup"])
def test_rollback_restores_exact_network_content_mode_and_local_json(runner, protocol, phase):
    name = "gre0" if protocol == "gre" else "wg0"
    runner.failure = ["uci", "commit", "network"] if phase == "commit" else ["ifup", name]
    local = runner.path.parent / "gre0.json"
    local.write_bytes(b'{"name":"before"}\n')
    with pytest.raises(RuntimeError, match="simulated"):
        apply(runner, protocol)
    assert (["uci", "revert", "network"] in runner.log) is (phase == "commit")
    if phase == "ifup":
        assert runner.snapshots == [b"original\r\n"]
    assert runner.path.read_bytes() == b"original\r\n"
    assert stat.S_IMODE(runner.path.stat().st_mode) == 0o640
    assert local.read_bytes() == b'{"name":"before"}\n'


@pytest.mark.parametrize(("name", "protocol"), [
    ("wg0", "wireguard"), ("gre0", "gre"), ("gre0_addr", "gre"), ("gre0_r4_0", "gre"),
])
def test_generated_section_name_cannot_overwrite_user_network(runner, name, protocol):
    runner.output = f"network.{name}=interface\nnetwork.{name}.proto='static'\n"
    with pytest.raises(RuntimeError, match="network section"):
        apply(runner, protocol)
    assert not any({"delete", "set", "commit"}.intersection(command) for command in runner.log)


def test_wireguard_named_peers_and_reverse_anonymous_indices(runner):
    runner.output = """network.wg0=interface
network.wg0.proto='wireguard'
network.@wireguard_wg0[0]=wireguard_wg0
network.@wireguard_wg0[11]=wireguard_wg0
network.@wireguard_wg0[2]=wireguard_wg0
network.named_peer=wireguard_wg0
network.someone_else=wireguard_wg01
"""
    service_manager.OpenWrtUciManager(runner).delete_config("wg0")
    assert [command[-1] for command in runner.log if "delete" in command] == [
        "network.@wireguard_wg0[11]", "network.@wireguard_wg0[2]", "network.@wireguard_wg0[0]",
        "network.named_peer", "network.wg0",
    ]


def test_partial_peer_deletion_must_revert_without_commit(runner):
    runner.output = "network.wg0=interface\nnetwork.wg0.proto='wireguard'\nnetwork.named=wireguard_wg0"
    runner.failure = ["uci", "-q", "delete", "network.wg0"]
    with pytest.raises(RuntimeError, match="simulated"):
        service_manager.OpenWrtUciManager(runner).delete_config("wg0")
    assert ["uci", "-q", "delete", "network.named"] in runner.log
    assert ["uci", "revert", "network"] in runner.log
    assert ["uci", "commit", "network"] not in runner.log


def test_gre_stop_requires_an_owned_section(runner):
    assert not gre.stop_openwrt_gre_interface("gre0")["changed"]
    assert not any("ifdown" in command for command in runner.log)
    runner.output = "network.gre0=interface\nnetwork.gre0.link42_gre_name='gre0'\n"
    assert gre.stop_openwrt_gre_interface("gre0")["changed"]
    assert ["ifdown", "gre0"] in runner.log
    assert ["ifdown", "gre0_addr"] not in runner.log
    assert ["uci", "-q", "set", "network.gre0.auto=0"] in runner.log


@pytest.mark.parametrize(
    ("protocol", "active", "failure"),
    [
        ("wireguard", {"wg0"}, ["ifup", "wg0"]),
        ("wireguard", set(), ["ifup", "wg0"]),
        ("gre", {"gre0", "gre0_addr"}, ["ifup", "gre0_addr"]),
        ("gre", {"gre0"}, ["ifup", "gre0"]),
        ("gre", set(), ["ifup", "gre0_addr"]),
    ],
)
def test_rollback_restores_only_original_active_interfaces(runner, protocol, active, failure):
    runner.active = {"wan", *active}
    runner.once = failure
    with pytest.raises(RuntimeError, match="simulated") as exc:
        apply(runner, protocol)
    assert "restore failed" not in str(exc.value)
    assert runner.snapshots == [b"original\r\n"]
    assert runner.active == {"wan", *active}
    rollback = runner.log[runner.log.index(["ubus", "call", "network", "reload"]) + 1:]
    assert [name for command, name in rollback if command == "ifup"] == sorted(active)
    assert all("wan" not in command for command in runner.log)


def test_cannot_confirm_recovery_after_second_error(runner):
    runner.active.add("wg0")
    runner.failure = ["ifup", "wg0"]
    with pytest.raises(RuntimeError, match="simulated UCI failure.*runtime restore failed.*wg0"):
        apply(runner, "wireguard")
    assert runner.log.count(runner.failure) == 2
    assert runner.path.read_bytes() == b"original\r\n"


@pytest.mark.parametrize("protocol", ["wireguard", "gre"])
@pytest.mark.parametrize("error", ["broken sensitive", '{"up":true,"pending":true}', '{"up":"false"}'])
def test_unknown_or_unsettled_state_prevents_deployment(runner, protocol, error):
    runner.status_error = error
    with pytest.raises(RuntimeError, match="OpenWrt interface") as exc:
        apply(runner, protocol)
    assert "sensitive" not in str(exc.value)
    assert not any({"set", "commit", "ifdown", "ifup", "reload"}.intersection(command) for command in runner.log)


def test_failed_gre_stop_commit_restores_both_interfaces(runner):
    runner.active.update(["gre0", "gre0_addr"])
    runner.output = "network.gre0.link42_gre_name='gre0'\nnetwork.gre0_addr.link42_gre_name='gre0'"
    runner.once = ["uci", "commit", "network"]
    with pytest.raises(RuntimeError, match="simulated"):
        gre.stop_openwrt_gre_interface("gre0")
    assert runner.active == {"gre0", "gre0_addr"}
    assert runner.snapshots == [b"original\r\n"]


def test_gre_rename_restores_owned_sections_after_delayed_failure(runner):
    runner.output = "network.old.link42_gre_name='old'\nnetwork.old_addr.link42_gre_name='old'"
    runner.active.update(["old", "old_addr"])
    runner.up_noop.add("gre0_addr")
    config = {**GRE, "previous_interface_name": "old"}
    saved = runner.path.parent / "old.json"
    saved.write_text('{"interface_name":"old"}')
    with pytest.raises(RuntimeError, match="did not settle: gre0_addr"):
        gre.start_openwrt_gre_interface(config, str(runner.path.parent))
    assert runner.active == {"old", "old_addr"}
    assert saved.exists() and not (runner.path.parent / "gre0.json").exists()
    assert runner.snapshots == [b"original\r\n"]
    runner.log.clear()
    runner.up_noop.clear()
    result = gre.start_openwrt_gre_interface(config, str(runner.path.parent))
    assert runner.log.count(["uci", "commit", "network"]) == 1
    assert runner.active == {"gre0", "gre0_addr"}
    assert not saved.exists() and result["previous_config_cleanup"]["deleted"]


def test_full_gre_route_budget_executes_all_writes_and_reports_success(runner, monkeypatch):
    routes = [f"10.{i}.0.0/16" for i in range(256)]
    result = gre.start_openwrt_gre_interface({**GRE, "routes": routes}, str(runner.path.parent))
    targets = [command for command in runner.log if ".target=" in command[-1] and "_r4_" in command[-1]]
    assert len(targets) == 256
    assert targets[-1][-1] == "network.gre0_r4_255.target=10.255.0.0"
    assert result["command_count"] > 1280 and result["commands_truncated"]
    assert result["runtime_status"] == "running"
    validate_agent_result_json(result)
    client = AgentClient(AgentConfig("http://controller", 1, "token"))
    sent = []
    monkeypatch.setattr(client, "_post_json", lambda path, data: sent.append((path, data)))
    client.report_task(12, "succeeded", result)
    assert len(sent) == 1 and sent[0][1]["status"] == "succeeded"
    assert len(json.dumps(sent[0][1]).encode()) < AGENT_BODY_LIMIT
    assert not client.pending_task_reports
    client.close()


@pytest.mark.parametrize("failure", [None, ["ifup", "wg1"], ["uci", "commit", "network"]])
def test_openwrt_wireguard_rename_uses_single_recoverable_commit(runner, failure):
    runner.output = "network.wg0=interface\nnetwork.wg0.proto='wireguard'\nnetwork.peer=wireguard_wg0"
    runner.active.add("wg0")
    runner.once = failure
    manager = service_manager.OpenWrtUciManager(runner)
    if failure:
        with pytest.raises(RuntimeError, match="simulated"):
            manager.apply_config("wg1", WG, previous_name="wg0")
        assert runner.path.read_bytes() == b"original\r\n"
        assert runner.active == {"wg0"}
    else:
        result = manager.apply_config("wg1", WG, previous_name="wg0")
        assert runner.active == {"wg1"}
        assert result["rename_cleanup"]["confirmed"]
    assert runner.log.count(["uci", "commit", "network"]) == 1
    assert ["uci", "-q", "delete", "network.wg0"] in runner.log
    assert ["uci", "-q", "delete", "network.peer"] in runner.log


@pytest.mark.parametrize("proto", ["static", "wireguard", "gre"])
def test_openwrt_wireguard_rename_does_not_replace_existing_section(runner, proto):
    runner.output = "network.wg0.proto='wireguard'\nnetwork.wg1.proto='" + proto + "'"
    with pytest.raises(RuntimeError, match="already exists"):
        service_manager.OpenWrtUciManager(runner).apply_config("wg1", WG, previous_name="wg0")
    assert not any("delete" in cmd or "set" in cmd or "commit" in cmd for cmd in runner.log)


@pytest.mark.parametrize("protocol", ["gre", "wireguard"])
@pytest.mark.parametrize("change", ["pending", "committed"])
def test_external_edit_after_commit_survives_failed_activation(runner, protocol, change, monkeypatch):
    def run(command, allow_failure):
        if command[0] == "ifup":
            if change == "pending":
                runner.pending = "network.lan.proto='dhcp'"
            else:
                runner.path.write_bytes(b"external LAN edit")
            raise RuntimeError("activation error")
        return runner(command, allow_failure)

    monkeypatch.setattr(gre, "run_command", run)
    with pytest.raises(RuntimeError, match="activation error") as failure:
        if protocol == "gre":
            gre.start_openwrt_gre_interface(GRE, str(runner.path.parent))
        else:
            service_manager.OpenWrtUciManager(run).apply_config("wg0", WG)
    assert ["uci", "revert", "network"] not in runner.log
    assert not runner.snapshots and not (runner.path.parent / "gre0.json").exists()
    if change == "pending":
        assert runner.pending and runner.path.read_bytes() == b"original\r\n"
    else:
        assert runner.path.read_bytes() == b"external LAN edit"
        backup, = runner.path.parent.glob(".network.link42-backup-*")
        assert backup.read_bytes() == b"original\r\n" and str(backup) in str(failure.value)


@pytest.mark.parametrize("protocol", ["gre", "wireguard"])
@pytest.mark.parametrize("change", ["pending", "committed"])
def test_intervening_admin_change_before_commit_is_never_published_or_overwritten(runner, protocol, change, monkeypatch):
    def run(command, allow_failure):
        if command[1] == "set":
            if change == "pending":
                runner.pending = "network.lan.proto='dhcp'"
            else:
                runner.path.write_bytes(b"admin update")
        return runner(command, allow_failure)

    monkeypatch.setattr(gre, "run_command", run)
    with pytest.raises(RuntimeError, match="pending changes|configuration changed"):
        if protocol == "gre":
            gre.apply_openwrt_gre_config(GRE, str(runner.path.parent))
        else:
            service_manager.OpenWrtUciManager(run).apply_config("wg0", WG)
    assert ["uci", "commit", "network"] not in runner.log
    assert not runner.snapshots and not (runner.path.parent / "gre0.json").exists()
    if change == "pending":
        assert ["uci", "revert", "network"] not in runner.log
        assert runner.path.read_bytes() == b"original\r\n"
    else:
        assert runner.path.read_bytes() == b"admin update"


@pytest.mark.parametrize("action", ["stop", "delete"])
@pytest.mark.parametrize("remaining", ["gre0", "gre0_addr"])
def test_missing_gre_section_with_live_interface_retains_local_record(runner, action, remaining, monkeypatch):
    monkeypatch.setattr(gre, "openwrt_gre_available", lambda: True)
    runner.active.add(remaining)
    config = {**GRE, "requires_uci_backend": True, "config_identity": "gre:1:fixture"}
    local = runner.path.parent / "gre0.json"
    local.write_text(json.dumps(config))
    method = gre.stop_gre_interface if action == "stop" else gre.delete_gre_config
    with pytest.raises(RuntimeError, match="cannot confirm OpenWrt interface is stopped"):
        method(config, config_dir=str(runner.path.parent))
    assert local.exists() and runner.active == {remaining}
    assert not any("ifdown" in command or "commit" in command for command in runner.log)


@pytest.mark.parametrize("action", ["stop", "delete"])
@pytest.mark.parametrize("actual", [True, False])
def test_gre_cleanup_rejects_backend_change_before_reading_or_stopping(runner, action, actual, monkeypatch):
    monkeypatch.setattr(gre, "openwrt_gre_available", lambda: actual)
    config = {**GRE, "requires_uci_backend": not actual}
    method = gre.stop_gre_interface if action == "stop" else gre.delete_gre_config
    with pytest.raises(RuntimeError, match="backend changed"):
        method(config, config_dir=str(runner.path.parent))
    assert not runner.log


def test_uci_uses_a_private_staging_directory_but_checks_the_default_one(runner, monkeypatch):
    from pathlib import Path

    from link42_agent import system
    from link42_agent.commands import CommandResult

    calls = []

    def run(command, **kwargs):
        calls.append(command)
        if command[1] == "-t":
            private = Path(command[2])
            assert private.is_dir() and stat.S_IMODE(private.stat().st_mode) == 0o700
        return CommandResult(0, "", "")

    monkeypatch.setattr(system, "run_bounded_command", run)
    transition = openwrt_network.NetworkTransition(system.run_command, "uci", "ifup", "ifdown")
    with openwrt_network.protect_network_file(runner.path, transition), openwrt_network.uci_changes(
        system.run_command, "uci", transition=transition,
    ):
        transition.change(["uci", "set", "network.gre0=interface"])
        transition.change(["uci", "commit", "network"])
    assert calls[0] == calls[2] == ["uci", "changes", "network"]
    assert calls[1][1] == calls[3][1] == "-t" and calls[1][2] == calls[3][2]
    assert not Path(calls[1][2]).exists()
    assert openwrt_network.uci_execution_command(["uci", "show", "network"]) == ["uci", "show", "network"]


@pytest.mark.parametrize("protocol", ["wireguard", "gre"])
def test_admin_commit_during_failed_commit_cleanup_is_kept(runner, protocol, monkeypatch):
    runner.failure = ["uci", "commit", "network"]

    def run(command, allow_failure):
        if command == ["uci", "revert", "network"]:
            runner.path.write_bytes(b"admin change after failure")
        return runner(command, allow_failure)

    monkeypatch.setattr(gre, "run_command", run)
    with pytest.raises(RuntimeError, match="previous config saved"):
        if protocol == "gre":
            gre.apply_openwrt_gre_config(GRE, str(runner.path.parent))
        else:
            service_manager.OpenWrtUciManager(run).apply_config("wg0", WG)
    assert runner.path.read_bytes() == b"admin change after failure"
    backup, = runner.path.parent.glob(".network.link42-backup-*")
    assert backup.read_bytes() == b"original\r\n"
    assert stat.S_IMODE(backup.stat().st_mode) == 0o600
