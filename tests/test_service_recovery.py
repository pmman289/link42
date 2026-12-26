"""用临时文件和可模拟命令部分生效的服务管理器检查节点恢复行为。"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import stat

import pytest

from link42_agent import middleware as mw
from link42_agent.config import AgentConfig


UDP = {
    "mode": "client", "instance": "link42-test", "listen_host": "127.0.0.1", "listen_port": 21000,
    "remote_host": "192.0.2.10", "remote_port": 25000, "password": "test-only",
}
MIMIC = {"instance": "link42-test", "bind_interface": "eth0", "peer_host": "192.0.2.10", "peer_port": 25000}
CONFIG = AgentConfig("https://controller.invalid", 1, "test")
BACKENDS = ["systemd", "openwrt-procd"]


@dataclass
class State:
    active: bool = False
    startup: str = "disabled"


class Services:
    """允许命令改变状态后才返回错误，复现超时和部分失败的恢复路径。"""

    def __init__(self, root):
        self.root = root
        self.backend = "systemd"
        self.actions = []
        self.states: dict[str, State] = {}
        self.failures: dict[str, list[object]] = {}

    def key(self, mode="client"):
        if self.backend == "systemd":
            return mw.unit_name(mode, UDP["instance"])
        return str(mw.init_path(mode, UDP["instance"]))

    def run(self, command, allow_failure):
        operation = command[1]
        if command[0] == "systemctl":
            assert self.backend == "systemd"
            key = command[-1]
        else:
            assert self.backend == "openwrt-procd"
            key = command[0]
            assert Path(key).is_relative_to(self.root) and Path(key).is_file()
        self.actions.append(operation)
        state = self.states.setdefault(key, State())
        code, out, err = 0, "", ""
        if operation in {"status", "is-active"}:
            code = 0 if state.active else 3
            out = "active" if state.active else "inactive"
        elif operation in {"enabled", "is-enabled"}:
            code = 1 if state.startup == "disabled" else 0
            out = state.startup if operation == "is-enabled" else ""
        elif operation == "enable":
            state.startup = "enabled-runtime" if "--runtime" in command else "enabled"
        elif operation == "disable":
            state.startup = "disabled"
            if "--now" in command:
                state.active = False
        elif operation in {"restart", "start", "stop"}:
            state.active = operation != "stop"
        elif operation != "daemon-reload":
            pytest.fail(f"unexpected operation {operation}")
        if self.failures.get(operation):
            error = self.failures[operation].pop(0)
            if isinstance(error, Exception):
                raise error
            if error:
                code, out, err = 1, "", str(error)
        return {"command": command, "returncode": code, "stdout": out, "stderr": err}


@pytest.fixture
def node(tmp_path, monkeypatch):
    for attribute, name in {
        "UDP2RAW_CONFIG_DIR": "config", "OPENWRT_INIT_DIR": "init.d",
        "UDP2RAW_BIN": "bin/udp2raw", "UDP2RAW_LIBEXEC": "libexec/wrapper",
        "UDP2RAW_SERVER_UNIT": "systemd/server.service", "UDP2RAW_CLIENT_UNIT": "systemd/client.service",
        "MIMIC_CONFIG_DIR": "mimic-snippets", "MIMIC_SYSTEM_CONFIG_DIR": "mimic", "MIMIC_BIN": "bin/mimic",
    }.items():
        monkeypatch.setattr(mw, attribute, tmp_path / name)

    def reject(*_args, **_kwargs):
        pytest.fail("unexpected system or network operation")

    services = Services(tmp_path)
    monkeypatch.setattr(mw, "UDP2RAW_SERVICE_PREFIX", "link42-test")
    monkeypatch.setattr(mw, "udp2raw_service_backend", lambda: services.backend)
    monkeypatch.setattr(mw, "detect_udp2raw_asset", lambda: "test-asset")
    monkeypatch.setattr(mw, "run_command", services.run)
    monkeypatch.setattr(mw, "detect_service_manager", reject)
    monkeypatch.setattr(mw, "open_controller_asset", reject)
    monkeypatch.setattr(mw.request, "urlopen", reject)
    monkeypatch.setattr(mw.shutil, "which", lambda _: str(mw.MIMIC_BIN))
    monkeypatch.setattr(mw, "download_asset", lambda _config, _asset, target: target.write_bytes(b"new"))
    return services


def write(path, content, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    path.chmod(mode)
    return path


def existing(node, active, startup, mode="client"):
    key = node.key(mode)
    node.states[key] = State(active, startup)
    config = write(mw.config_file_for_mode(mode), b"link42-test old\nother unchanged\n")
    if node.backend == "openwrt-procd":
        write(Path(key), b"old init\n", 0o750)
    return config


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize("other_instance", [True, False])
def test_failed_first_apply_stops_and_disables_only_the_new_instance(node, backend, other_instance):
    node.backend = backend
    config = mw.config_file_for_mode("client")
    if other_instance:
        write(config, b"other unchanged\n")
    node.failures["restart"] = ["restart refused"]
    with pytest.raises(RuntimeError, match="restart refused"):
        mw.apply_udp2raw(UDP)
    assert node.actions[-4:] == ["enable", "restart", "stop", "disable"]
    assert node.states[node.key()] == State()
    assert not mw.init_path("client", UDP["instance"]).exists()
    assert not mw.config_file_for_mode("server").exists()
    if other_instance:
        assert config.read_bytes() == b"other unchanged\n"
    else:
        assert not config.exists()


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize("active", [False, True])
@pytest.mark.parametrize("startup", ["disabled", "enabled"])
def test_apply_restores_running_and_boot_state_independently(node, backend, active, startup):
    node.backend = backend
    config = existing(node, active, startup)
    node.failures["restart"] = [RuntimeError("restart timeout")]
    with pytest.raises(RuntimeError, match="restart timeout"):
        mw.apply_udp2raw(UDP)
    assert node.states[node.key()] == State(active, startup)
    assert node.actions.count("restart") == 1 + int(active)
    assert node.actions.count("disable") == int(startup == "disabled")
    assert config.read_bytes() == b"link42-test old\nother unchanged\n"
    assert stat.S_IMODE(config.stat().st_mode) == 0o600
    if backend == "openwrt-procd":
        script = Path(node.key())
        assert script.read_bytes() == b"old init\n"
        assert stat.S_IMODE(script.stat().st_mode) == 0o750


def test_runtime_only_enablement_does_not_become_persistent(node):
    existing(node, True, "enabled-runtime")
    node.failures["restart"] = ["start failed"]
    with pytest.raises(RuntimeError, match="start failed"):
        mw.apply_udp2raw(UDP)
    assert node.states[node.key()] == State(True, "enabled-runtime")
    assert node.actions[-3:] == ["disable", "enable", "restart"]


@pytest.mark.parametrize("backend", BACKENDS)
def test_failed_enable_can_be_partial_but_cannot_restart_a_stopped_service(node, backend):
    node.backend = backend
    existing(node, False, "disabled")
    node.failures["enable"] = ["enable failed"]
    with pytest.raises(RuntimeError, match="enable failed"):
        mw.apply_udp2raw(UDP)
    assert node.actions[-2:] == ["enable", "disable"]
    assert "restart" not in node.actions and "stop" not in node.actions
    assert node.states[node.key()] == State()


@pytest.mark.parametrize("backend,probe", [("systemd", "is-active"), ("openwrt-procd", "enabled")])
def test_unknown_service_state_aborts_before_any_write(node, backend, probe):
    node.backend = backend
    config = existing(node, True, "enabled")
    before = config.stat().st_ino
    node.failures[probe] = ["access denied"]
    with pytest.raises(RuntimeError):
        mw.apply_udp2raw(UDP)
    assert config.stat().st_ino == before
    assert not {"stop", "restart", "disable", "enable"} & set(node.actions)


def test_procd_failed_cleanup_retains_retry_entry_and_reports_all_failures(node):
    node.backend = "openwrt-procd"
    node.failures = {"restart": ["start failed"], "stop": [OSError("stop failed")], "disable": ["boot failed"]}
    with pytest.raises(RuntimeError, match="rollback failed") as caught:
        mw.apply_udp2raw(UDP)
    for detail in ("start failed", "stop failed", "boot failed", node.key()):
        assert detail in str(caught.value)
    assert "test-only" not in str(caught.value)
    assert Path(node.key()).exists()
    assert not mw.config_file_for_mode("client").exists()
    mw.delete_udp2raw(UDP)
    assert not Path(node.key()).exists()


def test_failed_file_restore_cannot_restart_unrestored_config(node, monkeypatch):
    config = existing(node, True, "disabled")
    original = mw.atomic_write_text

    def write_once(path, content, mode):
        if content.startswith("link42-test old"):
            raise OSError("disk full")
        original(path, content, mode=mode)

    monkeypatch.setattr(mw, "atomic_write_text", write_once)
    node.failures["restart"] = ["cannot start"]
    with pytest.raises(RuntimeError, match="rollback failed") as caught:
        mw.apply_udp2raw(UDP)
    assert str(config) in str(caught.value)
    assert "disk full" in str(caught.value) and "cannot start" in str(caught.value)
    assert node.actions.count("restart") == 1 and node.actions[-1] == "disable"
    backup, = config.parent.glob(".link42-*.bak")
    assert str(backup) in str(caught.value)
    assert stat.S_IMODE(backup.stat().st_mode) == 0o600
    assert backup.read_bytes() == b"link42-test old\nother unchanged\n"


def test_both_restore_and_backup_errors_reach_the_report(node, monkeypatch):
    existing(node, True, "disabled")
    node.failures["restart"] = ["restart failed"]

    def fail_backup(*_args, **_kwargs):
        raise OSError("backup unavailable")

    def fail_service(command, allow_failure):
        if "restart" in command:
            monkeypatch.setattr(mw, "atomic_write_text", fail_backup)
            monkeypatch.setattr(mw, "atomic_write_bytes", fail_backup)
        return node.run(command, allow_failure)

    monkeypatch.setattr(mw, "run_command", fail_service)
    with pytest.raises(RuntimeError) as caught:
        mw.apply_udp2raw(UDP)
    assert "Could not preserve backup: backup unavailable" in str(caught.value)
    assert "restart failed" in str(caught.value)
    assert "test-only" not in str(caught.value)


@pytest.mark.parametrize("stage", ["is-enabled", "restart"])
def test_shared_config_concurrent_changes_are_not_overwritten(node, monkeypatch, stage):
    config = existing(node, True, "disabled")
    node.failures["restart"] = ["reload refused"]

    def concurrent_change(command, allow_failure):
        if command[1] == stage:
            config.write_bytes(b"other manually-updated\n")
        return node.run(command, allow_failure)

    monkeypatch.setattr(mw, "run_command", concurrent_change)
    with pytest.raises(RuntimeError, match="changed on node") as caught:
        mw.apply_udp2raw(UDP)
    assert config.read_bytes() == b"other manually-updated\n"
    if stage == "restart":
        assert node.actions.count("restart") == 1
        assert "reload refused" in str(caught.value)
        backup, = config.parent.glob(".link42-*.bak")
        assert backup.read_bytes() == b"link42-test old\nother unchanged\n"
    else:
        assert node.actions == ["is-active", "is-enabled"]


@pytest.mark.parametrize("backend", BACKENDS)
def test_failed_delete_of_second_legacy_role_recovers_the_first_role_too(node, backend):
    node.backend = backend
    modes = ["server", "client"]
    configs = [existing(node, True, "enabled", mode) for mode in modes]
    node.failures["disable"] = [None, "denied"]
    with pytest.raises(RuntimeError, match="denied"):
        mw.delete_udp2raw({"instance": UDP["instance"]})
    assert all(node.states[node.key(mode)] == State(True, "enabled") for mode in modes)
    assert all(path.read_bytes() == b"link42-test old\nother unchanged\n" for path in configs)
    if backend == "openwrt-procd":
        assert all(Path(node.key(mode)).read_bytes() == b"old init\n" for mode in modes)


def test_delete_reloads_only_after_removal_and_recovers_config_on_error(node):
    config = existing(node, False, "enabled")
    node.failures["daemon-reload"] = ["reload failed"]
    with pytest.raises(RuntimeError, match="reload failed"):
        mw.delete_udp2raw(UDP)
    assert config.read_bytes() == b"link42-test old\nother unchanged\n"
    assert node.states[node.key()] == State(False, "enabled")


def test_procd_rejects_redirected_init_before_any_command(node):
    node.backend = "openwrt-procd"
    outside = write(node.root / "outside", b"unrelated")
    mw.OPENWRT_INIT_DIR.mkdir()
    Path(node.key()).symlink_to(outside)
    with pytest.raises(ValueError, match="regular file"):
        mw.apply_udp2raw(UDP)
    assert outside.read_bytes() == b"unrelated" and not node.actions


def test_mimic_apply_failure_keeps_manual_config_and_its_service_stopped(node):
    config = write(mw.mimic_system_config_path("eth0"), b"# manual\n", 0o640)
    node.failures["restart"] = ["mimic failed"]
    with pytest.raises(RuntimeError, match="mimic failed"):
        mw.apply_mimic(MIMIC)
    assert node.states["mimic@eth0.service"] == State()
    assert config.read_bytes() == b"# manual\n"
    assert stat.S_IMODE(config.stat().st_mode) == 0o640
    assert not mw.mimic_instance_path("eth0", MIMIC["instance"]).exists()


def test_mimic_rollback_restores_enablement_after_partial_disable(node):
    mw.apply_mimic(MIMIC)
    node.failures["disable"] = ["stop failed"]
    with pytest.raises(RuntimeError, match="stop failed"):
        mw.stop_mimic(MIMIC)
    assert node.states["mimic@eth0.service"] == State(True, "enabled")
    assert mw.mimic_instance_path("eth0", MIMIC["instance"]).is_file()
    assert "192.0.2.10" in mw.mimic_system_config_path("eth0").read_text()


def installation():
    return [
        write(mw.UDP2RAW_BIN, b"old binary", 0o755),
        write(mw.UDP2RAW_LIBEXEC, b"old wrapper", 0o700),
        write(mw.UDP2RAW_SERVER_UNIT, b"old server", 0o644),
        write(mw.UDP2RAW_CLIENT_UNIT, b"old client", 0o644),
    ]


def backup_dirs():
    return list(mw.UDP2RAW_BIN.parent.glob("link42-udp2raw-install-*"))


def test_failed_install_restore_preserves_unique_backup_and_other_files(node, monkeypatch):
    binary, *others = installation()
    copy = mw.shutil.copy2

    def fail_restore(source, target):
        if source.parent.name.startswith("link42-udp2raw-install-") and source.name == "binary":
            target.write_bytes(b"partial copy")
            raise OSError("restore disk full")
        return copy(source, target)

    monkeypatch.setattr(mw.shutil, "copy2", fail_restore)
    node.failures["daemon-reload"] = ["initial reload failed"]
    with pytest.raises(RuntimeError, match="rollback failed") as caught:
        mw.install_udp2raw(CONFIG)
    backup, = backup_dirs()
    for detail in ("initial reload failed", "restore disk full", str(binary), str(backup)):
        assert detail in str(caught.value)
    assert stat.S_IMODE(backup.stat().st_mode) == 0o700
    assert (backup / "binary").read_bytes() == b"old binary"
    assert binary.read_bytes() == b"new"
    assert not list(binary.parent.glob("*.restore"))
    assert [path.read_bytes() for path in others] == [b"old wrapper", b"old server", b"old client"]


@pytest.mark.parametrize("repeat_failure", [True, False])
def test_install_reloads_restored_units_and_keeps_backups_if_reload_still_fails(node, repeat_failure):
    files = installation()
    before = [(path.read_bytes(), path.stat().st_mode) for path in files]
    node.failures["daemon-reload"] = ["initial failure", "recovery failure" if repeat_failure else None]
    with pytest.raises(RuntimeError, match="initial failure") as caught:
        mw.install_udp2raw(CONFIG)
    assert node.actions == ["daemon-reload", "daemon-reload"]
    assert [(path.read_bytes(), path.stat().st_mode) for path in files] == before
    if repeat_failure:
        backup, = backup_dirs()
        assert "recovery failure" in str(caught.value) and str(backup) in str(caught.value)
    else:
        assert backup_dirs() == []


def test_backup_failure_does_not_overwrite_unchanged_executables(node, monkeypatch):
    files = installation()
    before = [path.stat().st_ino for path in files]
    copy = mw.shutil.copy2

    def fail_backup(source, target):
        if source == mw.UDP2RAW_SERVER_UNIT:
            raise OSError("cannot back up unit")
        return copy(source, target)

    monkeypatch.setattr(mw.shutil, "copy2", fail_backup)
    with pytest.raises(OSError, match="cannot back up unit"):
        mw.install_udp2raw(CONFIG)
    assert [path.stat().st_ino for path in files] == before
    assert not node.actions and not backup_dirs()


def test_install_cannot_follow_a_binary_symlink(node):
    external = write(node.root / "external", b"outside")
    mw.UDP2RAW_BIN.parent.mkdir()
    mw.UDP2RAW_BIN.symlink_to(external)
    with pytest.raises(ValueError, match="regular file"):
        mw.install_udp2raw(CONFIG)
    assert external.read_bytes() == b"outside" and mw.UDP2RAW_BIN.is_symlink()
    assert not backup_dirs()
