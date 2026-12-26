"""只使用临时文件和命令替身，覆盖配置切换与故障恢复。"""
from __future__ import annotations

import json
import stat
from unittest.mock import Mock

import pytest

from link42_agent import gre, system
from link42_agent.service_manager import DirectWgQuickManager


@pytest.fixture
def direct(monkeypatch):
    runner = Mock()
    monkeypatch.setattr(system, "detect_service_manager", lambda _run: DirectWgQuickManager(runner))
    monkeypatch.setattr(system, "run_command", runner)
    return runner


def test_wireguard_backup_permissions_and_exact_bytes(direct, tmp_path):
    target = tmp_path / "wg0.conf"
    original = b"# old\r\nPrivateKey = previous\r\n"
    target.write_bytes(original)
    target.chmod(0o644)
    backup = system.publish_wireguard_config(target, "new")
    assert backup == tmp_path / "wg0.conf.link42-backup"
    assert target.read_bytes() == b"new"
    assert backup.read_bytes() == original
    assert stat.S_IMODE(backup.stat().st_mode) == 0o600
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    direct.assert_not_called()


@pytest.mark.parametrize("existing", [True, False])
def test_wireguard_dry_run_never_publishes_or_rotates_backups(direct, tmp_path, existing):
    root = tmp_path / "wg"
    target = root / "wg0.conf"
    backup = root / "wg0.conf.link42-backup"
    if existing:
        root.mkdir()
        target.write_bytes(b"old")
        backup.write_bytes(b"older")
    result = system.apply_wireguard_config(
        {"interface_name": "wg0", "previous_interface_name": "wg1", "config": "[Interface]\nPrivateKey = test"},
        str(root), dry_run=True,
    )
    assert result["dry_run"] is True and result["changed"] is False
    if existing:
        assert target.read_bytes() == b"old"
        assert backup.read_bytes() == b"older"
    else:
        assert not root.exists()
    direct.assert_not_called()


def test_failed_wireguard_backup_keeps_prior_backup_and_target(direct, tmp_path, monkeypatch):
    target = tmp_path / "wg0.conf"
    target.write_text("current")
    backup = tmp_path / "wg0.conf.link42-backup"
    backup.write_text("previous")
    monkeypatch.setattr(system, "atomic_write_bytes", Mock(side_effect=OSError("full disk")))
    with pytest.raises(OSError, match="full disk"):
        system.apply_wireguard_config({"interface_name": "wg0", "config": "new"}, str(tmp_path))
    assert target.read_text() == "current"
    assert backup.read_text() == "previous"
    direct.assert_not_called()


def test_wireguard_restores_non_utf8_config_after_failure(direct, tmp_path):
    target = tmp_path / "wg0.conf"
    target.write_bytes(b"# \xff\nold")
    direct.side_effect = RuntimeError("cannot restart")
    with pytest.raises(RuntimeError, match="cannot restart"):
        system.apply_wireguard_config({"interface_name": "wg0", "config": "new"}, str(tmp_path))
    assert target.read_bytes() == b"# \xff\nold"


@pytest.mark.parametrize("code,detail", [(124, "timed out"), (1, "Operation not permitted"), (1, "")])
def test_unknown_wireguard_state_never_allows_delete(direct, tmp_path, code, detail):
    target = tmp_path / "wg0.conf"
    target.write_text("current")
    direct.return_value = {"returncode": code, "stdout": "", "stderr": detail}
    assert system.get_wireguard_status({"interface_name": "wg0"})["runtime_status"] == "unknown"
    with pytest.raises(RuntimeError):
        system.delete_wireguard_config({"interface_name": "wg0"}, str(tmp_path))
    with pytest.raises(RuntimeError):
        system.assert_wireguard_stopped("wg0")
    with pytest.raises(RuntimeError):
        system.cleanup_previous_wireguard_interface("wg0", "wg1", DirectWgQuickManager(direct), str(tmp_path))
    assert target.read_text() == "current"
    assert all(call.args[0][:2] == ["wg", "show"] for call in direct.call_args_list)


def test_unknown_disable_result_keeps_wireguard_file(direct, tmp_path, monkeypatch):
    monkeypatch.setattr(system, "DEFAULT_WIREGUARD_DIR", str(tmp_path))
    target = tmp_path / "wg0.conf"
    target.write_text("current")
    manager = Mock()
    manager.name = "systemd"
    manager.state.return_value = {"managed": True}
    monkeypatch.setattr(system, "detect_service_manager", lambda _run: manager)
    direct.side_effect = [
        {"returncode": 1, "stderr": "Unable to access interface: No such device"},
        {"returncode": 1, "stderr": "permission denied"},
    ]
    with pytest.raises(RuntimeError):
        system.delete_wireguard_config({"interface_name": "wg0"}, str(tmp_path))
    assert target.exists()


@pytest.fixture
def gre_runner(monkeypatch, tmp_path):
    runner = Mock(return_value={"returncode": 0, "stdout": "", "stderr": ""})
    monkeypatch.setattr(gre, "SYS_CLASS_NET", tmp_path)
    monkeypatch.setattr(gre, "ip_command", lambda: "ip")
    monkeypatch.setattr(gre, "systemctl_command", lambda: "systemctl")
    monkeypatch.setattr(gre, "gre_systemd_available", lambda: False)
    monkeypatch.setattr(gre, "openwrt_gre_available", lambda: False)
    monkeypatch.setattr(gre, "run_command", runner)
    return runner


def _gre_payload(**values):
    return {
        "interface_name": "gre0",
        "outer_local_ip": "203.0.113.1", "outer_remote_ip": "198.51.100.1",
        **values,
    }


@pytest.mark.parametrize("previous", ["gre0", "old"])
def test_gre_restart_does_not_repeat_previous_rename(gre_runner, tmp_path, previous):
    gre.start_gre_interface(_gre_payload(previous_interface_name=previous), str(tmp_path))
    path = tmp_path / "gre0.json"
    assert path.exists()
    assert not json.loads(path.read_text()).get("previous_interface_name")
    # 即使早期版本将改名前的名字持久化，也不能在开机时重复清理已复用的名称。
    path.write_text(json.dumps(_gre_payload(previous_interface_name="old")))
    old = tmp_path / "old.json"
    old.write_text("a different connection")
    gre_runner.reset_mock()
    gre.start_gre_from_config("gre0", str(tmp_path))
    assert old.read_text() == "a different connection"
    assert all("old" not in call.args[0] for call in gre_runner.call_args_list)


def test_gre_restart_rejects_mismatched_filename(gre_runner, tmp_path):
    (tmp_path / "other.json").write_text(json.dumps(_gre_payload()))
    with pytest.raises(ValueError):
        gre.start_gre_from_config("other", str(tmp_path))
    gre_runner.assert_not_called()


@pytest.mark.parametrize("use_systemd", [True, False])
def test_gre_delete_preserves_configuration_when_stop_fails(gre_runner, tmp_path, monkeypatch, use_systemd):
    monkeypatch.setattr(gre, "gre_systemd_available", lambda: use_systemd)
    gre_runner.return_value = {"returncode": 1, "stderr": "Operation not permitted"}
    path = tmp_path / "gre0.json"
    path.write_text("current")
    with pytest.raises(RuntimeError):
        gre.delete_gre_config(_gre_payload(), str(tmp_path))
    assert path.read_text() == "current"
    assert gre.gre_status(_gre_payload())["runtime_status"] == "unknown"


def test_gre_delete_validates_both_names_before_modifying_local_state(gre_runner, tmp_path):
    path = tmp_path / "gre0.json"
    path.write_text("current")
    with pytest.raises(ValueError):
        gre.delete_gre_config(_gre_payload(previous_interface_name="invalid name"), str(tmp_path))
    assert path.read_text() == "current"
    gre_runner.assert_not_called()


def test_gre_stop_remains_idempotent_when_link_is_missing(gre_runner):
    gre_runner.return_value = {"returncode": 1, "stderr": 'Cannot find device "gre0"'}
    result = gre.stop_gre_interface(_gre_payload())
    assert not result["changed"]
    assert result["runtime_status"] == "stopped"
