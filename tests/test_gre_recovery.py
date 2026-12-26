"""仅用临时设备目录和命令替身验证 GRE 运行状态与持久配置的共同恢复。"""
from __future__ import annotations

import json
from unittest.mock import Mock

import pytest

from gre_fixtures import Host
from link42_agent import gre, main
from link42_agent.systemd_state import read_unit_state


PREVIOUS = {
    "interface_name": "site0", "outer_local_ip": "192.0.2.1", "outer_remote_ip": "192.0.2.2",
    "tunnel_ips": ["10.1.0.1/30"], "routes": ["10.2.0.0/16"],
}
NEXT = {**PREVIOUS, "interface_name": "site1", "previous_interface_name": "site0", "outer_remote_ip": "192.0.2.9"}


@pytest.fixture
def host(tmp_path, monkeypatch):
    host = Host(tmp_path)
    monkeypatch.setattr(gre, "SYS_CLASS_NET", host.sys)
    monkeypatch.setattr(gre, "openwrt_gre_available", lambda: False)
    monkeypatch.setattr(gre, "gre_systemd_available", lambda: False)
    monkeypatch.setattr(gre, "systemctl_command", lambda: "systemctl")
    monkeypatch.setattr(gre, "ip_command", lambda: "ip")
    monkeypatch.setattr(gre, "install_gre_systemd_unit", lambda *a, **kw: {})
    monkeypatch.setattr(gre, "run_command", host)
    return host


@pytest.mark.parametrize("renaming", [False, True])
@pytest.mark.parametrize("was_up", [True, False])
@pytest.mark.parametrize("phase", [["ip", "tunnel", "add"], ["ip", "addr", "add"], ["ip", "route", "replace"]])
def test_linux_device_restored_after_failed_replacement(host, renaming, was_up, phase):
    data = json.dumps(PREVIOUS)
    host.config("site0").write_text(data)
    host.device("site0", was_up)
    host.fail_once = phase
    payload = NEXT if renaming else {**PREVIOUS, "outer_remote_ip": "192.0.2.9"}
    with pytest.raises(RuntimeError, match="configuration failed") as exc:
        gre.start_gre_interface(payload, str(host.root))
    assert "incomplete" not in str(exc.value)
    assert host.config("site0").read_text() == data and not host.config("site1").exists()
    assert host.installed == {"site0": PREVIOUS["outer_remote_ip"]}
    assert bool(int((host.sys / "site0" / "flags").read_text(), 0) & 1) is was_up
    assert ["ip", "route", "replace", "10.2.0.0/16", "dev", "site0"] in host.calls


def test_failed_device_recreation_raises_and_preserves_original(host):
    host.config("site0").write_text(json.dumps(PREVIOUS))
    host.device("site0")
    host.fail_once = ["ip", "addr", "add"]
    host.recover_failure = True
    with pytest.raises(RuntimeError, match="configuration failed.*cleanup incomplete.*restore failed"):
        gre.start_gre_interface(NEXT, str(host.root))
    assert host.config("site0").exists()


@pytest.mark.parametrize("was_active", [False, True])
@pytest.mark.parametrize("startup", [None, "enabled", "enabled-runtime"])
@pytest.mark.parametrize("phase", ["daemon-reload", "enable", "restart"])
def test_renamed_service_failure_restores_only_old_active_and_enabled_states(host, monkeypatch, was_active, startup, phase):
    monkeypatch.setattr(gre, "gre_systemd_available", lambda: True)
    host.config("site0").write_text(json.dumps(PREVIOUS))
    if was_active:
        host.active.add("site0")
        host.device("site0")
    if startup:
        host.enabled["site0"] = startup
    host.fail_once = ["systemctl", phase]
    with pytest.raises(RuntimeError, match="configuration failed") as exc:
        gre.start_gre_interface(NEXT, str(host.root))
    assert "incomplete" not in str(exc.value)
    assert host.active == ({"site0"} if was_active else set())
    assert host.enabled == ({"site0": startup} if startup else {})
    assert host.installed == ({"site0": PREVIOUS["outer_remote_ip"]} if was_active else {})
    assert host.config("site0").exists() and not host.config("site1").exists()


def test_same_service_original_settings_are_live_again_after_failed_update(host, monkeypatch):
    monkeypatch.setattr(gre, "gre_systemd_available", lambda: True)
    host.config("site0").write_text(json.dumps(PREVIOUS))
    host.active.add("site0")
    host.device("site0")
    host.fail_once = ["systemctl", "restart"]
    with pytest.raises(RuntimeError, match="configuration failed"):
        gre.start_gre_interface({**PREVIOUS, "outer_remote_ip": "192.0.2.9"}, str(host.root))
    assert host.active == {"site0"} and not host.enabled
    assert host.installed == {"site0": PREVIOUS["outer_remote_ip"]}


@pytest.mark.parametrize("state", ["activating", "deactivating", "reloading", "unknown-state"])
def test_service_in_transition_is_not_modified(host, monkeypatch, state):
    monkeypatch.setattr(gre, "gre_systemd_available", lambda: True)
    fake = Mock(side_effect=[
        {"returncode": 3, "stdout": state}, {"returncode": 1, "stdout": "disabled"},
    ])
    monkeypatch.setattr(gre, "run_command", fake)
    with pytest.raises(RuntimeError, match="cannot determine"):
        gre.start_gre_interface(PREVIOUS, str(host.root))
    assert not host.config("site0").exists()
    assert fake.call_count == 2


def test_service_not_installed_or_unreadable():
    stopped = {"returncode": 3, "stdout": "inactive"}
    absent = {"returncode": 1, "stderr": "Failed to get unit file state for unit1: No such file or directory"}
    assert read_unit_state(Mock(side_effect=[stopped, absent]), "ctl", "unit1") == (False, "disabled")
    for error in [
        {"returncode": 1, "stderr": "permission denied"},
        {"returncode": 124}, {"returncode": 0, "stdout": "enabled", "truncated": True},
        {"returncode": 1, "stdout": "masked"},
    ]:
        with pytest.raises(RuntimeError):
            read_unit_state(Mock(side_effect=[stopped, error]), "ctl", "unit1")


def test_capability_refresh_discards_gre_probe_cache(host, monkeypatch):
    from link42_common.connection_types import GRE_START_WITH_CONFIG

    class Tools:
        available = False

        def which(self, name):
            return "ip" if name == "ip" and self.available else None

    tools = Tools()
    monkeypatch.setattr(gre, "shutil", tools)
    monkeypatch.setattr(main, "get_agent_platform", lambda: {"service_manager": "direct"})
    monkeypatch.setattr(main, "build_capabilities", lambda platform: [GRE_START_WITH_CONFIG] if gre.gre_runtime_supported() else [])
    main.reset_snapshot_cache()
    try:
        for available in (False, True, False):
            tools.available = available
            main.reset_snapshot_cache()
            assert (GRE_START_WITH_CONFIG in main.cached_agent_snapshot().capabilities) is available
    finally:
        main.reset_snapshot_cache()
        gre.refresh_gre_probes()
