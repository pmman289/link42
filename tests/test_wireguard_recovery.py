"""WireGuard 改名必须先确认原接口、保留配置，验证新接口后才清理。"""
from __future__ import annotations

from pathlib import Path
import stat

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
        self.before = None

    def __call__(self, command, allow_failure):
        self.calls.append(command)
        if self.before:
            self.before(command)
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


def request_for(host, operation="rename"):
    payload = {
        **PAYLOAD, "config_identity": "wg:1:test-instance", "enable_on_boot": not host.direct,
        "expected_config_sha256": digest("saved"),
    }
    if operation == "unguarded-rename":
        del payload["expected_config_sha256"]
    if operation in ("create", "replace"):
        payload.update(rename_with_rollback=False, previous_interface_name=None)
        if operation == "create":
            payload["expected_config_sha256"] = "absent"
        else:
            (host.root / "wg1.conf").write_text("saved")
    return payload


def files(root):
    return {file.name: (file.stat().st_ino, file.read_bytes()) for file in root.iterdir()}


def assert_read_only(host, snapshot):
    assert files(host.root) == snapshot
    assert all(command[1] in {"show", "is-active", "is-enabled"} for command in host.calls)


@pytest.mark.parametrize("operation", ["create", "replace", "rename", "unguarded-rename"])
def test_retry_after_lost_success_is_read_only_and_preserves_backup(host, operation):
    payload = request_for(host, operation)
    first = system.apply_wireguard_config(payload, str(host.root))
    assert first["changed"] and host.running == {"wg1"}
    snapshot = files(host.root)
    receipt = host.root / ".wg1.conf.link42-receipt"
    assert stat.S_IMODE(receipt.stat().st_mode) == 0o600
    assert "test-only" not in receipt.read_text() and payload["config_identity"] not in receipt.read_text()
    host.calls.clear()
    result = system.apply_wireguard_config({**payload, "depends_on_task_id": 7}, str(host.root))
    assert not result["changed"] and result["runtime_status"] == "running"
    if operation != "unguarded-rename":
        assert result["file_guard_verified"]
    if "rename" in operation:
        assert result["rename_cleanup"] == {
            "previous_interface_name": "wg0", "confirmed": True, "delete_config": {"changed": False},
        }
    if operation in {"rename", "replace"}:
        assert Path(first["backup_path"]).read_text() == "saved"
    assert_read_only(host, snapshot)


@pytest.mark.parametrize("operation", ["create", "replace", "rename", "unguarded-rename"])
def test_identical_external_config_and_running_device_are_insufficient_for_a_retry(host, operation):
    payload = request_for(host, operation)
    if "rename" in operation:
        (host.root / "wg0.conf").unlink()
    (host.root / "wg1.conf").write_text(PAYLOAD["config"])
    host.running.add("wg1")
    snapshot = files(host.root)
    with pytest.raises(RuntimeError, match="check the interface|Check the interface"):
        system.apply_wireguard_config(payload, str(host.root))
    assert_read_only(host, snapshot)


@pytest.mark.parametrize("change", [
    "old-device", "old-config", "new-inode", "edited-file", "wrong-instance", "wrong-expectation",
    "inactive", "missing-receipt", "wrong-receipt", "missing-target",
])
def test_stale_or_ambiguous_rename_receipt_never_controls_either_device(host, change):
    payload = request_for(host)
    system.apply_wireguard_config(payload, str(host.root))
    target = host.root / "wg1.conf"
    marker = host.root / ".wg1.conf.link42-receipt"
    if change == "old-device":
        host.running.add("wg0")
    elif change == "old-config":
        (host.root / "wg0.conf").write_text("another user's config")
    elif change == "new-inode":
        replacement = host.root / "replacement"
        replacement.write_text(PAYLOAD["config"])
        replacement.replace(target)
    elif change == "edited-file":
        target.write_text("other edit")
    elif change == "wrong-instance":
        payload["config_identity"] = "wg:1:other-instance"
    elif change == "wrong-expectation":
        payload["expected_config_sha256"] = digest("unknown old config")
    elif change == "inactive":
        host.running.clear()
    elif change == "missing-receipt":
        marker.unlink()
    elif change == "wrong-receipt":
        marker.write_text("invalid")
    elif change == "missing-target":
        target.unlink()
    host.calls.clear()
    snapshot = files(host.root)
    with pytest.raises(RuntimeError, match="configuration changed|already exists|changed during deployment"):
        system.apply_wireguard_config(payload, str(host.root))
    assert_read_only(host, snapshot)


def test_deploying_the_current_baseline_still_restarts_and_delete_removes_the_receipt(host):
    payload = request_for(host, "create")
    system.apply_wireguard_config(payload, str(host.root))
    payload["expected_config_sha256"] = digest(payload["config"])
    host.calls.clear()
    result = system.apply_wireguard_config(payload, str(host.root))
    assert result["changed"] and any(command[1] in ("up", "restart") for command in host.calls)
    assert (host.root / ".wg1.conf.link42-receipt").is_file()
    host.running.clear()
    system.delete_wireguard_config(payload, str(host.root))
    assert not (host.root / ".wg1.conf.link42-receipt").exists()
    assert not (host.root / "wg1.conf").exists()


def test_a_failed_restart_that_cannot_stop_still_restores_the_previously_stopped_file(host):
    payload = request_for(host, "replace")
    target = host.root / "wg1.conf"
    host.failure = "noop"

    def interrupt(command):
        if command[1] in ("stop", "down"):
            raise RuntimeError("stop failed")

    host.before = interrupt
    with pytest.raises(RuntimeError, match="did not start.*rollback incomplete.*stop failed.*wg1.conf.link42-backup"):
        system.apply_wireguard_config(payload, str(host.root))
    assert target.read_text() == (host.root / "wg1.conf.link42-backup").read_text() == "saved"
    assert not (host.root / ".wg1.conf.link42-receipt").exists()
    assert not host.enabled


@pytest.mark.parametrize("phase", ["start", "stop"])
@pytest.mark.parametrize("action", ["rewrite", "remove", "identical"])
def test_same_name_external_edit_during_activation_or_recovery_is_preserved(host, phase, action):
    payload = request_for(host, "replace")
    target = host.root / "wg1.conf"
    if phase == "stop":
        host.failure = "noop"

    def interrupt(command):
        if command[1] not in (("start", "up") if phase == "start" else ("stop", "down")):
            return
        if action == "remove":
            target.unlink()
        else:
            temp = host.root / "replacement"
            temp.write_text("external" if action == "rewrite" else payload["config"])
            temp.replace(target)

    host.before = interrupt
    with pytest.raises(RuntimeError, match="rollback incomplete.*changed during deployment.*wg1.conf.link42-backup"):
        system.apply_wireguard_config(payload, str(host.root))
    if action == "remove":
        assert not target.exists()
    else:
        assert target.read_text() == ("external" if action == "rewrite" else payload["config"])
    assert (host.root / "wg1.conf.link42-backup").read_text() == "saved"
    assert not (host.root / ".wg1.conf.link42-receipt").exists()


@pytest.mark.parametrize("change", ["target", "old", "device"])
def test_rename_conflict_during_old_stop_restores_only_an_unchanged_source(host, change):
    payload = request_for(host)
    host.running.add("wg0")
    target = host.root / "wg1.conf"
    old = host.root / "wg0.conf"

    def interrupt(command):
        if command[1] in ("stop", "down"):
            if change == "device":
                host.running.add("wg1")
            else:
                (target if change == "target" else old).write_text("other edit")

    host.before = interrupt
    with pytest.raises(RuntimeError, match="changed|already exists"):
        system.apply_wireguard_config(payload, str(host.root))
    assert old.read_text() == ("other edit" if change == "old" else "saved")
    assert ("wg0" in host.running) is (change != "old")
    assert ("wg1" in host.running) is (change == "device")
    assert not target.exists() if change != "target" else target.read_text() == "other edit"
    assert not (host.root / ".wg1.conf.link42-receipt").exists()


def test_concurrent_target_edit_while_writing_backup_prevents_publish(host, monkeypatch):
    payload = request_for(host, "replace")
    target = host.root / "wg1.conf"
    write = system.atomic_write_bytes

    def interrupt(path, content, mode):
        write(path, content, mode)
        target.write_text("other edit")

    monkeypatch.setattr(system, "atomic_write_bytes", interrupt)
    with pytest.raises(RuntimeError, match="changed during deployment"):
        system.apply_wireguard_config(payload, str(host.root))
    assert target.read_text() == "other edit"
    assert (host.root / "wg1.conf.link42-backup").read_text() == "saved"
    assert not host.running


def test_completed_rename_receipt_is_not_issued_on_rollback(host):
    payload = request_for(host)
    host.failure = "start"
    with pytest.raises(RuntimeError, match="start failed"):
        system.apply_wireguard_config(payload, str(host.root))
    assert not (host.root / ".wg1.conf.link42-receipt").exists()
    host.failure = ""
    assert system.apply_wireguard_config(payload, str(host.root))["changed"]


def test_uci_file_guard_and_ambiguous_old_name_retry_leave_sections_alone(monkeypatch, tmp_path):
    calls = []

    def run(command, allow_failure):
        calls.append(command)
        assert command[:2] == ["wg", "show"] or command[:3] == ["uci", "-q", "show"]
        existing = "wg1" in command[-1]
        return {
            "returncode": 0 if existing else 1,
            "stdout": "network.wg1.proto='wireguard'" if existing else "",
            "stderr": "" if existing else "No such device",
        }

    monkeypatch.setattr(system, "run_command", run)
    monkeypatch.setattr(system, "detect_service_manager", service_manager.OpenWrtUciManager)
    guarded = {**PAYLOAD, "expected_config_sha256": digest("saved")}
    with pytest.raises(RuntimeError, match="wg-quick backend"):
        system.apply_wireguard_config(guarded, str(tmp_path))
    assert not calls
    for safe in (True, False):
        with pytest.raises(RuntimeError, match="check both UCI sections"):
            system.apply_wireguard_config({**PAYLOAD, "rename_with_rollback": safe}, str(tmp_path))
    assert not list(tmp_path.iterdir())


def cleanup_task(host, action, expected):
    config = AgentConfig("http://controller", 1, "test-only", wireguard_dir=str(host.root))
    payload = {"interface_name": "wg0", "expected_config_sha256": expected}
    return execute_registered_task(action, payload, config)


@pytest.mark.parametrize("active", [True, False])
def test_verified_stop_confirms_stopped_state_and_retains_original_file(host, active):
    if active:
        host.running.add("wg0")
    if not host.direct:
        host.enabled.add("wg0")
    snapshot = files(host.root)
    first = cleanup_task(host, WIREGUARD_TASKS.stop, digest("saved"))
    assert first["file_guard_verified"] and first["changed"] is active
    assert not host.running
    assert host.enabled == (set() if host.direct else {"wg0"})
    assert files(host.root) == snapshot
    host.calls.clear()
    again = cleanup_task(host, WIREGUARD_TASKS.stop, digest("saved"))
    assert again["file_guard_verified"] and not again["changed"]
    assert_read_only(host, snapshot)


@pytest.mark.parametrize("action", [WIREGUARD_TASKS.stop, WIREGUARD_TASKS.delete_config])
@pytest.mark.parametrize("expected", ["absent", digest("saved")])
def test_missing_file_and_unclaimed_service_are_a_read_only_cleanup(host, action, expected):
    (host.root / "wg0.conf").unlink()
    result = cleanup_task(host, action, expected)
    assert result["file_guard_verified"] and not result["changed"]
    assert_read_only(host, {})


@pytest.mark.parametrize("action", [WIREGUARD_TASKS.stop, WIREGUARD_TASKS.delete_config])
@pytest.mark.parametrize("case", ["missing-file", "external", "unowned", "device", "invalid", "replaced-during-check"])
def test_cleanup_guard_refuses_ambiguous_ownership_before_stop_or_disable(host, action, case):
    original = host.root / "wg0.conf"
    expected = digest("saved")
    if action == WIREGUARD_TASKS.stop or case in ("device", "missing-file"):
        host.running.add("wg0")
    if not host.direct:
        host.enabled.add("wg0")
    if case in ("device", "unowned"):
        expected = "absent"
    if case in ("device", "missing-file"):
        original.unlink()
    if case == "external":
        original.write_text("other edit")
    if case == "invalid":
        expected = None
    if case == "replaced-during-check":
        def replace(command):
            if command[:2] == ["wg", "show"]:
                temp = host.root / "replacement"
                temp.write_text("saved")
                temp.replace(original)
        host.before = replace
    before = set(host.running)
    with pytest.raises((RuntimeError, ValueError), match="missing|changed|precondition|stopped"):
        cleanup_task(host, action, expected)
    assert host.running == before
    assert host.enabled == (set() if host.direct else {"wg0"})
    assert all(command[1] in {"is-active", "is-enabled", "show"} for command in host.calls)
    if case in ("device", "missing-file"):
        assert not original.exists()
    else:
        assert original.read_text() == ("other edit" if case == "external" else "saved")


def test_stop_cannot_acknowledge_external_edit_from_down(host):
    host.running.add("wg0")

    def interrupt(command):
        if command[1] in ("stop", "down"):
            (host.root / "wg0.conf").write_text("other edit")

    host.before = interrupt
    with pytest.raises(RuntimeError, match="changed during deployment"):
        cleanup_task(host, WIREGUARD_TASKS.stop, digest("saved"))
    with pytest.raises(RuntimeError, match="configuration changed"):
        cleanup_task(host, WIREGUARD_TASKS.delete_config, digest("saved"))
    assert (host.root / "wg0.conf").read_text() == "other edit"


@pytest.mark.parametrize("action", [WIREGUARD_TASKS.stop, WIREGUARD_TASKS.delete_config])
def test_absent_guard_rejects_inactive_but_enabled_service(monkeypatch, tmp_path, action):
    host = Runner(tmp_path)
    host.enabled.add("wg0")
    monkeypatch.setattr(system, "DEFAULT_WIREGUARD_DIR", str(tmp_path))
    monkeypatch.setattr(system, "run_command", host)
    monkeypatch.setattr(system, "detect_service_manager", service_manager.SystemdServiceManager)
    with pytest.raises(RuntimeError, match="missing WireGuard config"):
        cleanup_task(host, action, "absent")
    assert host.enabled == {"wg0"}
    assert_read_only(host, {})


@pytest.mark.parametrize("action", [WIREGUARD_TASKS.stop, WIREGUARD_TASKS.delete_config])
def test_uci_rejects_wg_quick_cleanup_guard_before_any_service_operation(monkeypatch, tmp_path, action):
    monkeypatch.setattr(system, "run_command", lambda *_args, **_kwargs: pytest.fail("unexpected command"))
    monkeypatch.setattr(system, "detect_service_manager", service_manager.OpenWrtUciManager)
    with pytest.raises(RuntimeError, match="wg-quick backend"):
        cleanup_task(Runner(tmp_path), action, "absent")


def test_device_appearing_on_a_failed_start_is_not_stopped_during_rollback(host):
    payload = request_for(host, "create")

    def interrupt(command):
        if command[1] in ("start", "up"):
            host.running.add("wg1")
            raise RuntimeError("another device appeared")

    host.before = interrupt
    with pytest.raises(RuntimeError, match="cannot confirm ownership.*wg1.conf"):
        system.apply_wireguard_config(payload, str(host.root))
    assert host.running == {"wg1"}
    assert not any(cmd[1] in ("down", "stop", "disable") for cmd in host.calls)
    assert (host.root / "wg1.conf").read_text() == payload["config"]
    assert not (host.root / ".wg1.conf.link42-receipt").exists()


def test_failed_receipt_storage_keeps_committed_rename_and_blocks_ambiguous_replay(host, monkeypatch):
    from link42_agent import wireguard_files

    original = wireguard_files.atomic_write_bytes

    def write(path, content):
        if path.name.endswith(".link42-receipt"):
            raise OSError("no free space")
        original(path, content)

    monkeypatch.setattr(wireguard_files, "atomic_write_bytes", write)
    payload = request_for(host)
    result = system.apply_wireguard_config(payload, str(host.root))
    assert result["warnings"] and result["rename_cleanup"]["confirmed"]
    assert not (host.root / "wg0.conf").exists() and host.running == {"wg1"}
    snapshot = files(host.root)
    host.calls.clear()
    with pytest.raises(RuntimeError, match="refresh the configuration"):
        system.apply_wireguard_config(payload, str(host.root))
    assert_read_only(host, snapshot)


@pytest.mark.parametrize("change", ["file", "device"])
def test_guarded_delete_rechecks_runtime_and_file_after_disabling_service(monkeypatch, tmp_path, change):
    host = Runner(tmp_path)
    host.enabled.add("wg0")
    target = tmp_path / "wg0.conf"
    target.write_text("saved")
    monkeypatch.setattr(system, "DEFAULT_WIREGUARD_DIR", str(tmp_path))
    monkeypatch.setattr(system, "run_command", host)
    monkeypatch.setattr(system, "detect_service_manager", service_manager.SystemdServiceManager)

    def interrupt(command):
        if command[1] == "disable":
            assert "--now" not in command
            if change == "file":
                target.write_text("external")
            else:
                host.running.add("wg0")

    host.before = interrupt
    with pytest.raises(RuntimeError, match="still running|changed during deployment"):
        cleanup_task(host, WIREGUARD_TASKS.delete_config, digest("saved"))
    assert target.read_text() == ("saved" if change == "device" else "external")
    assert host.running == ({"wg0"} if change == "device" else set())


@pytest.mark.parametrize("action", [WIREGUARD_TASKS.stop, WIREGUARD_TASKS.delete_config])
def test_unknown_service_state_cannot_confirm_absent_cleanup(monkeypatch, tmp_path, action):
    host = Runner(tmp_path)

    def command(command, allow_failure):
        if command[1] == "is-enabled":
            return {"returncode": 1, "stdout": "", "stderr": "permission denied"}
        return host(command, allow_failure)

    monkeypatch.setattr(system, "DEFAULT_WIREGUARD_DIR", str(tmp_path))
    monkeypatch.setattr(system, "run_command", command)
    monkeypatch.setattr(system, "detect_service_manager", service_manager.SystemdServiceManager)
    with pytest.raises(RuntimeError, match="unknown WireGuard service state"):
        cleanup_task(host, action, "absent")
    assert_read_only(host, {})


@pytest.mark.parametrize("active", [False, True])
def test_checked_start_requires_a_current_file_even_for_an_already_running_device(host, active):
    if active:
        host.running.add("wg0")
    if not host.direct:
        host.enabled.add("wg0")
    snapshot = files(host.root)
    started = cleanup_task(host, WIREGUARD_TASKS.start, digest("saved"))
    assert started["file_guard_verified"] and started["changed"] is not active
    assert host.running == {"wg0"} and files(host.root) == snapshot
    host.calls.clear()
    for expected in ["absent", digest("other")]:
        with pytest.raises(RuntimeError, match="configuration changed"):
            cleanup_task(host, WIREGUARD_TASKS.start, expected)
    assert_read_only(host, snapshot)


@pytest.mark.parametrize("case", ["missing", "replaced", "edited-during-start"])
def test_guarded_start_never_acknowledges_a_missing_or_changed_config(host, case):
    original = host.root / "wg0.conf"
    if case == "missing":
        original.unlink()
    else:
        def interrupt(command):
            if command[1] in (("show",) if case == "replaced" else ("up", "start")):
                original.write_text("external")
        host.before = interrupt
    with pytest.raises(RuntimeError, match="changed"):
        cleanup_task(host, WIREGUARD_TASKS.start, digest("saved"))
    if case != "edited-during-start":
        assert all(command[1] in {"show", "is-active", "is-enabled"} for command in host.calls)
    if case != "missing":
        assert original.read_text() == "external"
