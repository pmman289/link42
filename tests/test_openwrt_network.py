"""OpenWrt UCI 缓冲区和磁盘文件的独立故障路径，所有系统命令均使用替身。"""

import stat

import pytest

from link42_agent import gre, service_manager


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
        failed = command == self.failure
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
    assert ["uci", "revert", "network"] in runner.log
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
