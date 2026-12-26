"""设备归属、持久化与报错隔离。所有系统操作均由测试替身接管。"""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
from unittest.mock import Mock

import pytest

from link42_agent import gre, service_manager, system
from link42_agent.commands import CommandResult
from link42_agent.config import AgentConfig
from link42_agent.task_handlers import execute_registered_task
from link42_agent.validation import validate_interface_name
from link42_common.connection_types import WIREGUARD_TASKS
from link42_wireguard import parse_wg_quick, render_wg_quick


GRE = {
    "interface_name": "tunnel0",
    "outer_local_ip": "192.0.2.1",
    "outer_remote_ip": "192.0.2.2",
}
OK = {"returncode": 0, "stdout": "", "stderr": ""}


@pytest.fixture
def devices(tmp_path, monkeypatch):
    devices = tmp_path / "net"
    devices.mkdir()
    monkeypatch.setattr(gre, "SYS_CLASS_NET", devices)
    monkeypatch.setattr(gre, "openwrt_gre_available", lambda: False)
    monkeypatch.setattr(gre, "gre_systemd_available", lambda: False)
    monkeypatch.setattr(gre, "ip_command", lambda: "ip")
    monkeypatch.setattr(gre, "run_command", Mock(return_value=OK))
    return devices


@pytest.mark.parametrize("item", [".", "..", "-bad", "x/y", 1, False, None])
def test_invalid_interface_name_cannot_become_a_command_argument(item):
    with pytest.raises(ValueError):
        validate_interface_name(item)


@pytest.mark.parametrize("override", [
    {"ttl": True}, {"ttl": 1.25}, {"ttl": "１２"}, {"mtu": 0}, {"mtu": False}, {"pmtudisc": "false"},
    {"routes": "10.0.0.0/8"}, {"routes": ["10.0.0.0/8"] * 257}, {"tunnel_ips": ["192.0.2.1/30"] * 129},
    {"key": True}, {"key": 4294967296}, {"key": "-1"},
    {"outer_local_ip": "fe80::1%-bad", "outer_remote_ip": "fe80::2"},
])
def test_invalid_gre_payload_changes_nothing_before_validation(devices, tmp_path, override):
    with pytest.raises(ValueError):
        gre.start_gre_interface({**GRE, **override}, str(tmp_path))
    gre.run_command.assert_not_called()
    assert not (tmp_path / "tunnel0.json").exists()


def test_gre_legacy_numeric_text_and_zero_key_are_preserved():
    config = gre.normalize_gre_payload({**GRE, "key": 0, "mtu": "1476", "ttl": "64"})
    assert (config["key"], config["mtu"], config["ttl"]) == ("0", 1476, 64)


@pytest.mark.parametrize("operation", ["apply_gre_config", "start_gre_interface", "delete_gre_config"])
@pytest.mark.parametrize("kind,owner", [("1", "tunnel0"), ("778", None), ("823", "different"), (None, "tunnel0")])
def test_non_gre_or_unmanaged_device_cannot_be_replaced(devices, tmp_path, kind, owner, operation):
    device = devices / "tunnel0"
    device.mkdir()
    if kind:
        (device / "type").write_text(kind)
    path = tmp_path / "tunnel0.json"
    if owner:
        path.write_text(json.dumps({"interface_name": owner}))
    with pytest.raises(RuntimeError):
        getattr(gre, operation)(GRE, str(tmp_path))
    gre.run_command.assert_not_called()
    if owner:
        assert json.loads(path.read_text()) == {"interface_name": owner}
    else:
        assert not path.exists()


@pytest.mark.parametrize("operation", ["start_gre_interface", "delete_gre_config"])
def test_old_interface_ownership_checked_before_touching_new_one(devices, tmp_path, operation):
    (devices / "old").mkdir()
    (devices / "old/type").write_text("1")
    with pytest.raises(RuntimeError, match="non-GRE"):
        getattr(gre, operation)({**GRE, "previous_interface_name": "old"}, str(tmp_path))
    gre.run_command.assert_not_called()
    assert not (tmp_path / "tunnel0.json").exists()


@pytest.mark.parametrize("kind", ["778", "823"])
def test_managed_device_can_be_stopped_through_guarded_systemd_command(devices, tmp_path, monkeypatch, kind):
    (devices / "tunnel0").mkdir()
    (devices / "tunnel0/type").write_text(kind)
    (tmp_path / "tunnel0.json").write_text(json.dumps(GRE))
    result = gre.stop_gre_interface(GRE, config_dir=str(tmp_path))
    assert result["runtime_status"] == "stopped"
    gre.run_command.assert_called_once_with(["ip", "link", "del", "tunnel0"], allow_failure=True)
    monkeypatch.setattr(gre, "agent_binary_path", lambda: "/bin/link42-agent")
    unit = gre.render_gre_systemd_unit(str(tmp_path))
    assert "ExecStop=/bin/link42-agent gre-stop %i" in unit
    assert "ip link del" not in unit


def test_failed_gre_cleanup_is_reported_and_retains_management_file(devices, tmp_path):
    def command(argv, allow_failure):
        if "add" in argv:
            (devices / "tunnel0").mkdir()
            (devices / "tunnel0/type").write_text("778")
        if "set" in argv:
            raise RuntimeError("setup failed")
        if "del" in argv and (devices / "tunnel0").exists():
            return {"returncode": 1, "stderr": "permission denied"}
        return OK

    gre.run_command.side_effect = command
    with pytest.raises(RuntimeError, match="setup failed.*cleanup incomplete"):
        gre.start_gre_interface(GRE, str(tmp_path))
    assert (tmp_path / "tunnel0.json").exists()


@pytest.mark.parametrize("action", ["start_wireguard_interface", "stop_wireguard_interface"])
@pytest.mark.parametrize("protocol,partial", [("static", False), ("wireguard_other", False), ("wireguard", True)])
def test_openwrt_never_controls_unverified_uci_sections(monkeypatch, action, protocol, partial):
    def command(argv, allow_failure):
        if argv == ["wg", "show", "lan"]:
            return OK if action.startswith("stop") else {**OK, "returncode": 1, "stderr": "No such device"}
        assert argv == ["uci", "-q", "show", "network.lan.proto"]
        return {**OK, "stdout": f"network.lan.proto='{protocol}'\n", "truncated": partial}

    monkeypatch.setattr(system, "run_command", command)
    monkeypatch.setattr(system, "detect_service_manager", service_manager.OpenWrtUciManager)
    with pytest.raises(RuntimeError, match="ownership"):
        getattr(system, action)({"interface_name": "lan"})


def test_new_wireguard_config_is_stopped_and_removed_if_enable_fails(monkeypatch, tmp_path):
    monkeypatch.setattr(system, "DEFAULT_WIREGUARD_DIR", str(tmp_path))
    manager = Mock()
    manager.name = "systemd"
    manager.state.return_value = {"managed": False, "active_state": "inactive"}
    manager.enable.side_effect = RuntimeError("enable failed")
    monkeypatch.setattr(system, "detect_service_manager", lambda _: manager)
    with pytest.raises(RuntimeError, match="enable failed"):
        system.apply_wireguard_config(
            {"interface_name": "wg0", "config": "new", "enable_on_boot": True}, str(tmp_path),
        )
    assert [action[0] for action in manager.mock_calls] == ["state", "restart", "enable", "stop"]
    assert not (tmp_path / "wg0.conf").exists()


def test_wireguard_rollback_keeps_a_concurrent_edit(monkeypatch, tmp_path):
    monkeypatch.setattr(system, "DEFAULT_WIREGUARD_DIR", str(tmp_path))
    path = tmp_path / "wg0.conf"
    path.write_text("old")

    def failed_restart(name):
        path.write_text("changed outside the agent")
        raise RuntimeError("restart failed")

    manager = Mock()
    manager.state.return_value = {"managed": True, "active_state": "active"}
    manager.restart.side_effect = failed_restart
    monkeypatch.setattr(system, "detect_service_manager", lambda _: manager)
    with pytest.raises(RuntimeError, match="rollback incomplete.*changed during deployment"):
        system.apply_wireguard_config({"interface_name": "wg0", "config": "new"}, str(tmp_path))
    assert path.read_text() == "changed outside the agent"
    assert (tmp_path / "wg0.conf.link42-backup").read_text() == "old"


@pytest.mark.parametrize("manager_class", [service_manager.SystemdServiceManager, service_manager.OpenRCServiceManager])
@pytest.mark.parametrize("case", ["managed", "enable", "rename", "start", "stop", "delete"])
def test_custom_directory_never_touches_an_incompatible_service(monkeypatch, tmp_path, manager_class, case):
    def state(name):
        managed = case not in ("enable", "rename") or name == "old"
        return {"managed": managed, "active_state": "active" if managed else "inactive"}

    runner = Mock(side_effect=AssertionError("service action attempted before validation"))
    manager = manager_class(runner)
    monkeypatch.setattr(manager, "state", state)
    monkeypatch.setattr(system, "detect_service_manager", lambda _: manager)
    monkeypatch.setattr(system, "get_wireguard_status", lambda _: {
        "runtime_status": "running" if case == "stop" else "stopped", "service": state("wg0"),
    })
    target = tmp_path / "wg0.conf"
    target.write_text("previous")
    config = AgentConfig("http://controller.test", 1, "fixture", wireguard_dir=str(tmp_path))
    action = {
        "start": WIREGUARD_TASKS.start, "stop": WIREGUARD_TASKS.stop, "delete": WIREGUARD_TASKS.delete_config,
    }.get(case, WIREGUARD_TASKS.apply_config)
    with pytest.raises(RuntimeError, match="custom WireGuard directory"):
        execute_registered_task(action, {
            "interface_name": "wg0", "config": "new", "previous_interface_name": "old" if case == "rename" else None,
            "enable_on_boot": case == "enable",
        }, config)
    assert target.read_text() == "previous"
    assert list(tmp_path.iterdir()) == [target]
    runner.assert_not_called()


def test_direct_custom_path_is_used_for_every_operation_and_rollback(monkeypatch, tmp_path):
    root = tmp_path / "custom location"
    root.mkdir()
    target = root / "wg0.conf"
    target.write_text("old")
    config = AgentConfig("http://controller.test", 1, "fixture", wireguard_dir=str(root))
    runner = Mock(return_value=OK)
    manager = service_manager.DirectWgQuickManager(runner)
    monkeypatch.setattr(system, "detect_service_manager", lambda _: manager)
    monkeypatch.setattr(system, "run_command", Mock(side_effect=AssertionError("unexpected global command runner")))
    state = manager.state("wg0")
    monkeypatch.setattr(system, "get_wireguard_status", Mock(side_effect=[
        {"runtime_status": status, "service": state} for status in ["stopped", "running", "stopped"]
    ]))
    payload = {"interface_name": "wg0", "config": "new", "enable_on_boot": True}
    result = execute_registered_task(WIREGUARD_TASKS.apply_config, payload, config)
    assert result["enable"]["returncode"] != 0 and result["warnings"]
    assert target.read_text() == "new"
    execute_registered_task(WIREGUARD_TASKS.start, payload, config)
    execute_registered_task(WIREGUARD_TASKS.stop, payload, config)
    runner.side_effect = [OK, RuntimeError("start failed"), OK, OK]
    with pytest.raises(RuntimeError, match="start failed"):
        execute_registered_task(WIREGUARD_TASKS.apply_config, {**payload, "config": "other"}, config)
    assert target.read_text() == "new"
    assert [c.args[0] for c in runner.call_args_list] == [
        ["wg-quick", action, str(target)] for action in ("down", "up", "up", "down", "down", "up", "down", "up")
    ]


def test_direct_default_directory_keeps_interface_name_argument(monkeypatch):
    runner = Mock(return_value=OK)
    manager = service_manager.DirectWgQuickManager(runner)
    monkeypatch.setattr(system, "detect_service_manager", lambda _: manager)
    monkeypatch.setattr(system, "get_wireguard_status", lambda _: {
        "runtime_status": "stopped", "service": manager.state("wg0"),
    })
    system.start_wireguard_interface({"interface_name": "wg0"})
    runner.assert_called_once_with(["wg-quick", "up", "wg0"], False)


@pytest.mark.parametrize("exception,code", [(FileNotFoundError, 127), (PermissionError, 126)])
def test_missing_command_does_not_look_like_a_missing_interface(monkeypatch, exception, code):
    monkeypatch.setattr(system, "run_bounded_command", Mock(side_effect=exception))
    result = system.run_command(["wg", "show", "wg0"], allow_failure=True)
    assert result["returncode"] == code
    assert not system.interface_is_absent(result)
    with pytest.raises(exception):
        system.run_command(["wg", "show", "wg0"], allow_failure=False)


@pytest.mark.parametrize("timeout", [True, False])
def test_command_output_cannot_echo_private_arguments(monkeypatch, timeout):
    secret = "credential-fixture"
    command = ["uci", "set", f"network.wg0.private_key={secret}"]
    completed = CommandResult(1, secret, secret)
    monkeypatch.setattr(system, "run_bounded_command", Mock(
        return_value=completed,
        side_effect=subprocess.TimeoutExpired(command, 5, output=secret, stderr=secret) if timeout else None,
    ))
    assert secret not in str(system.run_command(command, allow_failure=True))
    with pytest.raises(RuntimeError) as exc:
        system.run_command(command, allow_failure=False)
    assert secret not in str(exc.value)


def test_platform_interface_list_fits_the_controller_schema(monkeypatch):
    interfaces = [Path(f"eth{i:03d}") for i in reversed(range(300))]
    monkeypatch.setattr(Path, "iterdir", lambda _: iter([Path("a\nb"), Path("lo"), *interfaces]))
    assert system.network_interfaces() == [f"eth{i:03d}" for i in range(256)]


def test_wireguard_import_handles_inline_comments_bom_and_explicit_off():
    parsed = parse_wg_quick(
        "\ufeff[Interface] # node\r\nAddress = 192.0.2.1/30 # primary\r\n"
        "ListenPort = 51820 # port\nPrivateKey = private-fixture # comment\n"
        'PostUp = echo "#1"\nExtra = keep#me\n[Peer] # peer\nPublicKey = public # comment\n'
        "PresharedKey = shared-fixture\nAllowedIPs = 192.0.2.2/32 # peer\nPersistentKeepalive = off\n"
    )
    assert parsed.addresses == ["192.0.2.1/30"]
    assert parsed.listen_port == 51820 and parsed.private_key == "private-fixture"
    assert parsed.post_up == ['echo "#1"']
    assert parsed.extras == {"Extra": "keep#me"}
    peer, = parsed.peers
    assert peer.public_key == "public" and peer.allowed_ips == ["192.0.2.2/32"]
    assert peer.persistent_keepalive == 0 and not peer.warnings
    assert "private-fixture" not in repr(parsed) and "shared-fixture" not in repr(parsed)


@pytest.mark.parametrize("entry", [
    {"private_key": "key\n[Peer]"}, {"dns": ["192.0.2.1\rOption = other"]},
    {"table_name": "one\u2028two"}, {"post_up": ["line\x00data"]},
])
def test_wireguard_structured_values_can_only_render_one_line(entry):
    with pytest.raises(ValueError):
        render_wg_quick(entry, [])
    assert "First = yes\nSecond = yes" in render_wg_quick({"custom_config": "First = yes\nSecond = yes"}, [])


@pytest.mark.parametrize("key", ["LINK42_UDP2RAW_CONFIG_DIR", "LINK42_MIMIC_CONFIG_DIR", "LINK42_MIMIC_SYSTEM_CONFIG_DIR"])
def test_middleware_directories_are_selected_locally(key, tmp_path, monkeypatch):
    from link42_agent.middleware import _configured_directory

    monkeypatch.setenv(key, str(tmp_path / "instance"))
    assert _configured_directory(key, "/fallback") == tmp_path / "instance"
    for invalid in ("", "/", "./state", "/srv/example/../state"):
        monkeypatch.setenv(key, invalid)
        with pytest.raises(ValueError, match=key):
            _configured_directory(key, "/fallback")


@pytest.mark.parametrize("systemd", [False, True])
def test_interrupted_gre_rename_stops_both_names_and_keeps_configs(devices, tmp_path, monkeypatch, systemd):
    monkeypatch.setattr(gre, "gre_systemd_available", lambda: systemd)
    monkeypatch.setattr(gre, "systemctl_command", lambda: "systemctl")
    for name in ("tunnel0", "old"):
        (devices / name).mkdir()
        (devices / name / "type").write_text("778")
        (tmp_path / f"{name}.json").write_text(json.dumps({**GRE, "interface_name": name}))
    request = {**GRE, "previous_interface_name": "old"}
    preview = gre.stop_gre_interface(request, config_dir=str(tmp_path), dry_run=True)
    gre.run_command.assert_not_called()
    assert preview["previous_stop"]["commands"][-1] == ["ip", "link", "del", "old"]
    result = gre.stop_gre_interface(request, config_dir=str(tmp_path))
    assert result["runtime_status"] == result["previous_stop"]["runtime_status"] == "stopped"
    assert result["changed"] and result["previous_stop"]["changed"]
    assert [call.args[0] for call in gre.run_command.call_args_list] == [
        *preview["commands"], *preview["previous_stop"]["commands"],
    ]
    assert (tmp_path / "old.json").exists() and (tmp_path / "tunnel0.json").exists()


def test_gre_stop_checks_previous_owner_before_stopping_new_interface(devices, tmp_path):
    (devices / "old").mkdir()
    (devices / "old/type").write_text("778")
    with pytest.raises(RuntimeError, match="ownership"):
        gre.stop_gre_interface({**GRE, "previous_interface_name": "old"}, config_dir=str(tmp_path))
    gre.run_command.assert_not_called()


def test_gre_stop_current_and_previous_are_identical(devices, tmp_path):
    result = gre.stop_gre_interface({**GRE, "previous_interface_name": "tunnel0"}, config_dir=str(tmp_path))
    assert "previous_stop" not in result
    gre.run_command.assert_called_once_with(["ip", "link", "del", "tunnel0"], allow_failure=True)


def test_gre_stop_validates_openwrt_owners_before_any_changes(devices, tmp_path, monkeypatch):
    monkeypatch.setattr(gre, "openwrt_gre_available", lambda: True)
    monkeypatch.setattr(gre, "uci_command", lambda: "uci")
    monkeypatch.setattr(gre, "OPENWRT_NETWORK_CONFIG", tmp_path / "network")
    stop = Mock(side_effect=lambda name, **kw: {"changed": name == "old", "runtime_status": "stopped"})
    monkeypatch.setattr(gre, "stop_openwrt_gre_interface", stop)
    request = {**GRE, "previous_interface_name": "old"}
    gre.run_command.return_value = {**OK, "stdout": "network.old=interface\nnetwork.old.proto='static'"}
    with pytest.raises(RuntimeError, match="already in use"):
        gre.stop_gre_interface(request, config_dir=str(tmp_path))
    stop.assert_not_called()
    gre.run_command.return_value = {**OK, "stdout": "network.old=interface\nnetwork.old.link42_gre_name='old'"}
    result = gre.stop_gre_interface(request, config_dir=str(tmp_path))
    assert result["changed"] and result["previous_stop"]["changed"]
    assert [call.args[0] for call in stop.call_args_list] == ["tunnel0", "old"]


def test_gre_rejects_small_mtu_only_for_inner_ipv6(devices):
    payload = {**GRE, "outer_local_ip": "2001:db8::1", "outer_remote_ip": "2001:db8::2", "mtu": 1200}
    assert gre.normalize_gre_payload({**payload, "tunnel_ips": ["10.0.0.1/32"]})["mtu"] == 1200
    with pytest.raises(ValueError, match="1280"):
        gre.normalize_gre_payload({**payload, "tunnel_ips": ["fd00::1/128"]})
    assert gre.normalize_gre_payload({**payload, "tunnel_ips": ["fd00::1/128"], "mtu": 1280})["mtu"] == 1280
    gre.run_command.assert_not_called()


@pytest.mark.parametrize("discovered", [None, "/other/link42-agent"])
def test_frozen_gre_unit_uses_current_executable_even_outside_path(tmp_path, monkeypatch, discovered):
    from types import SimpleNamespace

    executable = str(tmp_path / "agent")
    monkeypatch.setattr(gre, "sys", SimpleNamespace(frozen=True, executable=executable))
    monkeypatch.setattr(gre.shutil, "which", lambda binary: discovered)
    monkeypatch.setattr(gre, "agent_source_pythonpath", lambda: pytest.fail("unexpected Python path lookup"))
    unit = gre.render_gre_systemd_unit(str(tmp_path))
    assert f"ExecStart={executable} gre-start %i" in unit
    assert f"ExecStop={executable} gre-stop %i" in unit
    assert "PYTHONPATH=" not in unit and "-m link42_agent" not in unit
