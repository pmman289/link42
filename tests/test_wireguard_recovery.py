"""WireGuard 改名必须先确认原接口、保留配置，验证新接口后才清理。"""
from __future__ import annotations

from pathlib import Path

import pytest

from link42_agent import service_manager, system
from link42_agent.config import AgentConfig
from link42_agent.task_handlers import execute_registered_task
from link42_common.connection_types import WIREGUARD_TASKS


PAYLOAD = {
    "interface_name": "wg1", "previous_interface_name": "wg0", "rename_with_rollback": True,
    "config": "[Interface]\nPrivateKey = test-only\n",
}


class Runner:
    def __init__(self, root):
        self.root = root
        self.calls = []
        self.running = set()
        self.enabled = set()
        self.failure = ""
        self.fail_recovery = False

    def __call__(self, command, allow_failure):
        self.calls.append(command)
        code, out, err = 0, "", ""
        if command[0] == "wg":
            if command[-1] not in self.running:
                code, err = 1, "No such device"
        else:
            if command[0] == "systemctl":
                name = command[-1].partition("@")[2].removesuffix(".service")
                action = command[1]
                if action == "is-active":
                    code, out = (0, "active") if name in self.running else (3, "inactive")
                if action == "is-enabled":
                    code, out = (0, "enabled") if name in self.enabled else (1, "disabled")
                if action == "enable":
                    self.enabled.add(name)
                if action == "disable":
                    self.enabled.discard(name)
                    if "--now" in command:
                        self.running.discard(name)
            elif command[0] == "wg-quick":
                name = Path(command[2]).stem
                action = {"up": "start", "down": "stop"}[command[1]]
            else:
                pytest.fail("unexpected command")
            if action == "stop":
                self.running.discard(name)
            if action in ("start", "restart"):
                assert (self.root / f"{name}.conf").exists()
                assert (self.root / "wg0.conf").exists()
                if name == "wg1":
                    assert "wg0" not in self.running
                    if self.failure == "outside":
                        (self.root / "wg0.conf").write_text("other edit")
                    if self.failure == "start":
                        raise RuntimeError("start failed")
                elif self.fail_recovery:
                    raise RuntimeError("original restart failed")
                if self.failure != "noop" or name == "wg0":
                    self.running.add(name)
            if action == "enable" and name == "wg1" and self.failure == "enable":
                raise RuntimeError("enable failed")
            if action == "disable" and name == "wg0" and self.failure == "disable":
                raise RuntimeError("disable failed")
        return {"returncode": code, "stdout": out, "stderr": err, "command": command}


@pytest.fixture(params=["systemd", "direct"])
def host(request, monkeypatch, tmp_path):
    runner = Runner(tmp_path)
    direct = request.param == "direct"
    manager = (service_manager.DirectWgQuickManager if direct else service_manager.SystemdServiceManager)(runner)
    runner.direct = direct
    monkeypatch.setattr(system, "DEFAULT_WIREGUARD_DIR", str(tmp_path))
    monkeypatch.setattr(system, "run_command", runner)
    monkeypatch.setattr(system, "detect_service_manager", lambda _: manager)
    (tmp_path / "wg0.conf").write_text("saved")
    return runner


def deploy(host):
    config = AgentConfig("http://controller", 1, "test-only", wireguard_dir=str(host.root))
    return execute_registered_task(WIREGUARD_TASKS.apply_config, {**PAYLOAD, "enable_on_boot": not host.direct}, config)


@pytest.mark.parametrize("active", [True, False])
def test_confirmed_rename_retains_old_file_until_new_endpoint_is_running(host, active):
    if active:
        host.running.add("wg0")
    if not host.direct:
        host.enabled.add("wg0")
    result = deploy(host)
    assert host.running == {"wg1"}
    assert host.enabled == (set() if host.direct else {"wg1"})
    assert not (host.root / "wg0.conf").exists()
    assert (host.root / "wg1.conf").read_text() == PAYLOAD["config"]
    assert result["rename_cleanup"] == {
        "previous_interface_name": "wg0", "confirmed": True, "delete_config": {"changed": True},
    }


@pytest.mark.parametrize("failure", ["start", "noop"])
@pytest.mark.parametrize("active", [True, False])
def test_incomplete_rename_recovers_original_activity_and_config(host, failure, active):
    if active:
        host.running.add("wg0")
    host.failure = failure
    with pytest.raises(RuntimeError, match="start failed|did not start"):
        deploy(host)
    assert host.running == ({"wg0"} if active else set())
    assert (host.root / "wg0.conf").read_text() == "saved"
    assert not (host.root / "wg1.conf").exists()
    assert not host.enabled


def test_failure_during_service_update_restores_boot_settings(monkeypatch, tmp_path):
    runner = Runner(tmp_path)
    runner.direct = False
    monkeypatch.setattr(system, "DEFAULT_WIREGUARD_DIR", str(tmp_path))
    monkeypatch.setattr(system, "run_command", runner)
    monkeypatch.setattr(system, "detect_service_manager", lambda _: service_manager.SystemdServiceManager(runner))
    (tmp_path / "wg0.conf").write_text("saved")
    for phase in ("enable", "disable"):
        runner.failure = phase
        runner.enabled.add("wg0")
        runner.running.add("wg0")
        with pytest.raises(RuntimeError, match=phase):
            deploy(runner)
        assert runner.enabled == runner.running == {"wg0"}
        assert (tmp_path / "wg0.conf").read_text() == "saved"
        assert not (tmp_path / "wg1.conf").exists()


def test_concurrent_edit_is_never_overwritten(host):
    host.running.add("wg0")
    host.failure = "outside"
    with pytest.raises(RuntimeError, match="previous WireGuard config changed"):
        deploy(host)
    assert (host.root / "wg0.conf").read_text() == "other edit"
    assert not (host.root / "wg1.conf").exists()


@pytest.mark.parametrize("conflict", ["running", "file", "no-source"])
def test_ownership_conflict_is_rejected_before_stopping(host, conflict):
    host.running.add("wg0")
    if conflict == "file":
        (host.root / "wg1.conf").write_text("not ours")
    elif conflict == "running":
        host.running.add("wg1")
    else:
        (host.root / "wg0.conf").unlink()
    with pytest.raises(RuntimeError, match="target|missing previous"):
        deploy(host)
    assert "wg0" in host.running
    assert not any(command[1] in {"stop", "down", "disable", "enable"} for command in host.calls)


def test_second_failure_is_visible_and_leaves_original_file(host):
    host.running.add("wg0")
    host.fail_recovery = True
    host.failure = "start"
    with pytest.raises(RuntimeError, match="start failed.*rename recovery failed.*original restart failed"):
        deploy(host)
    assert (host.root / "wg0.conf").read_text() == "saved"


def digest(content: str) -> str:
    from hashlib import sha256

    return sha256(content.encode("utf-8")).hexdigest()


def guarded_deploy(host, **changes):
    payload = {**PAYLOAD, "expected_config_sha256": digest("saved"), **changes}
    return system.apply_wireguard_config(payload, str(host.root))


@pytest.mark.parametrize("change", ["external-edit", "missing", "guard-format", "new-file", "new-device"])
def test_file_guard_prevents_overwriting_an_unverified_config_or_device(host, change):
    original = host.root / "wg0.conf"
    host.running.add("wg0")
    if change == "external-edit":
        original.write_text("external edit")
    elif change == "missing":
        original.unlink()
    elif change == "new-device":
        host.running.add("wg1")
    arguments = {}
    if change in {"new-file", "new-device"}:
        arguments = {
            "expected_config_sha256": "absent", "rename_with_rollback": False,
            "interface_name": "wg0" if change == "new-file" else "wg1", "previous_interface_name": None,
        }
    elif change == "guard-format":
        arguments = {"expected_config_sha256": ""}
    with pytest.raises((ValueError, RuntimeError), match="precondition|configuration changed|already exists"):
        guarded_deploy(host, **arguments)
    assert "wg0" in host.running
    assert not (host.root / "wg1.conf").exists()
    assert not (host.root / "wg0.conf.link42-backup").exists()
    assert not any(cmd[1] in {"down", "stop", "up", "restart", "disable"} for cmd in host.calls)
    if change != "missing":
        assert original.read_text() == ("external edit" if change == "external-edit" else "saved")


def test_import_replacement_retains_a_private_backup_after_success(host):
    import stat

    host.running.add("wg0")
    result = guarded_deploy(host)
    assert result["file_guard_verified"] is True
    assert result["rename_cleanup"]["confirmed"]
    original = host.root / "wg0.conf.link42-backup"
    assert stat.S_IMODE(original.stat().st_mode) == 0o600
    assert original.read_text() == "saved"
    assert host.running == {"wg1"}


def test_same_name_replacement_restores_stopped_config_after_failed_activation(host):
    # 令重启命令返回成功，但设备没有出现。旧文件不得作为恢复动作被意外启动。
    (host.root / "wg1.conf").write_text("saved")
    host.failure = "noop"
    with pytest.raises(RuntimeError, match="did not start"):
        guarded_deploy(host, previous_interface_name=None, rename_with_rollback=False)
    assert (host.root / "wg1.conf").read_text() == "saved"
    assert not host.running
    assert not host.enabled


def test_guarded_delete_refuses_an_external_edit_and_is_idempotent_when_missing(host):
    target = host.root / "wg0.conf"
    payload = {"interface_name": "wg0", "expected_config_sha256": digest("saved")}
    target.write_text("other")
    with pytest.raises(RuntimeError, match="configuration changed"):
        system.delete_wireguard_config(payload, str(host.root))
    assert target.read_text() == "other"
    target.write_text("saved")
    removed = system.delete_wireguard_config(payload, str(host.root))
    assert removed["file_guard_verified"] and removed["changed"] and not target.exists()
    again = system.delete_wireguard_config(payload, str(host.root))
    assert again["file_guard_verified"] and not again["changed"]
