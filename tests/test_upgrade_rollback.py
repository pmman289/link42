import json
import subprocess

import pytest

from link42_agent import upgrade

TICKET = "12" * 16


@pytest.mark.parametrize("service", ["link42-agent", "link42-agent.service", "agent.timer", "agent.socket"])
def test_schedule_systemd_upgrade_uses_transient_unit(monkeypatch, tmp_path, service):
    script = tmp_path / "upgrade.sh"
    monkeypatch.setattr(upgrade, "AGENT_SERVICE_NAME", service)
    monkeypatch.setattr(upgrade, "UPGRADE_SCRIPT", script)
    monkeypatch.setattr(upgrade, "subprocess_env", lambda: {"PATH": "/bin"})
    monkeypatch.setattr(upgrade.shutil, "which", lambda name: "/usr/bin/systemd-run")
    calls = []
    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: calls.append((args, kwargs)))

    upgrade.schedule_upgrade_script("systemd", TICKET)

    assert calls == [(([
        "systemd-run", f"--unit=link42-agent-upgrade-{service}-{TICKET}", "--on-active=1", str(script), TICKET,
    ],), {"check": True, "timeout": 15, "env": {"PATH": "/bin"}})]


@pytest.mark.parametrize("manager", ["systemd", "unsupported"])
def test_systemd_or_unknown_backend_never_falls_back_to_a_child_process(monkeypatch, manager):
    monkeypatch.setattr(upgrade.shutil, "which", lambda name: None)
    with pytest.raises(RuntimeError, match="systemd-run" if manager == "systemd" else "requires systemd"):
        upgrade.schedule_upgrade_script(manager, TICKET)


def test_schedule_openwrt_upgrade_detaches_process(monkeypatch, tmp_path):
    script = tmp_path / "upgrade's script.sh"
    monkeypatch.setattr(upgrade, "UPGRADE_SCRIPT", script)
    monkeypatch.setattr(upgrade, "subprocess_env", lambda: {"PATH": "/bin"})
    monkeypatch.setattr(upgrade.shutil, "which", lambda name: None)
    calls = []
    monkeypatch.setattr(subprocess, "Popen", lambda *args, **kwargs: calls.append((args, kwargs)))

    upgrade.schedule_upgrade_script("openwrt-uci", TICKET)

    assert calls == [(([
        "sh", "-c", 'sleep 2 && exec sh "$1" "$2"', "sh", str(script), TICKET,
    ],), {
        "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL, "stdin": subprocess.DEVNULL,
        "start_new_session": True, "env": {"PATH": "/bin"},
    })]


@pytest.mark.parametrize("service", [
    "link42-agent", "link42-agent.service", "n.timer", "n.socket", "n.mount", "n.test_", "A" * 64,
])
def test_systemd_always_addresses_the_literal_unit_installed_for_this_instance(tmp_path, monkeypatch, service):
    script = tmp_path / "upgrade.sh"
    monkeypatch.setattr(upgrade, "UPGRADE_SCRIPT", script)
    upgrade.write_systemd_upgrade_script(service, tmp_path / "bin")
    body = script.read_text()
    assert f"SERVICE_NAME='{service}.service'\n" in body
    commands = [line for line in body.splitlines() if "systemctl " in line]
    assert commands and all('"$SERVICE_NAME"' in command for command in commands)
    assert "systemctl stop \"$SERVICE_NAME\" || true" not in body


@pytest.mark.parametrize("service", ["", ".", "..", "-bad", "space here", "bad/name", "n\n", "n@x", "节", "A" * 65])
def test_invalid_service_names_never_become_upgrade_paths_or_service_arguments(tmp_path, monkeypatch, service):
    script = tmp_path / "upgrade.sh"
    monkeypatch.setattr(upgrade, "UPGRADE_SCRIPT", script)
    with pytest.raises(ValueError, match="service name"):
        upgrade._instance_directory(tmp_path, service)
    with pytest.raises(ValueError, match="service name"):
        upgrade.write_systemd_upgrade_script(service, tmp_path / "bin")
    with pytest.raises(ValueError, match="service name"):
        upgrade.write_openwrt_upgrade_script(service, tmp_path / "src", tmp_path / ".new", "0.7.0")
    assert not script.exists()


@pytest.mark.parametrize("backend", ["systemd", "openwrt-uci"])
def test_failed_rollback_keeps_backup_and_locks_until_health_check_passes(tmp_path, monkeypatch, backend):
    script = tmp_path / "upgrade.sh"
    monkeypatch.setattr(upgrade, "UPGRADE_SCRIPT", script)
    limits = upgrade._UpgradeLocks((tmp_path / "lock",), tmp_path / "lock" / TICKET)
    if backend == "systemd":
        upgrade.write_systemd_upgrade_script("node.timer", tmp_path / "bin", locks=limits)
        probe = 'wait_service_ready systemctl is-active --quiet "$SERVICE_NAME"'
        start = 'systemctl start "$SERVICE_NAME"'
    else:
        upgrade.write_openwrt_upgrade_script(
            "node.timer", tmp_path / "src", tmp_path / ".new", "0.7.0", locks=limits,
        )
        probe = 'wait_service_ready "$SERVICE" status'
        start = '"$SERVICE" start'

    body = script.read_text()
    helpers, remainder = body.split("\nrollback() {")
    rollback, transaction = remainder.split("trap rollback 0 HUP INT TERM", 1)
    assert helpers.count('"$@" >/dev/null 2>&1') == 2
    failed = helpers.split("rollback_failed() {")[1].split("\n}")[0]
    assert "write_state failed" in failed and "release_locks" not in failed
    assert rollback.index("cannot stop replacement service") < rollback.index(start)
    assert probe + " || rollback_failed 'restored service not active'" in rollback
    assert rollback.index(start) < rollback.index(probe) < rollback.index("write_state rolled_back")
    assert rollback.index("write_state rolled_back") < rollback.index("release_locks")
    assert transaction.index(start) < transaction.index(probe) < transaction.index("write_state healthy")
    assert transaction.index("write_state healthy") < transaction.index("release_locks")
    if backend == "systemd":
        assert "systemctl stop \"$SERVICE_NAME\" || rollback_failed 'cannot stop replacement service'" in rollback
        assert rollback.index("cannot stop replacement service") < rollback.index('install -m 0755 "$BACKUP_BIN"')
        assert 'TEMP_BIN=$(mktemp "$INSTALL_PATH.upgrade.XXXXXX")' in rollback
        assert 'mv -f "$TEMP_BIN" "$INSTALL_PATH"' in rollback
        assert 'mv -f "$BACKUP_BIN"' not in rollback
    else:
        assert "SERVICE='/etc/init.d/node.timer'" in body
        assert ".link42-agent-src.node.timer.bak'" in body
        assert '[ "$status" = 3 ] || rollback_failed' in rollback


def test_openwrt_rollback_recovers_from_filesystem_state_not_post_rename_flags(tmp_path, monkeypatch):
    script = tmp_path / "upgrade.sh"
    monkeypatch.setattr(upgrade, "UPGRADE_SCRIPT", script)
    monkeypatch.setattr(upgrade, "STATE_FILE", tmp_path / "state")
    upgrade.write_openwrt_upgrade_script("link42-agent", tmp_path / "src", tmp_path / ".new", "0.7.0")
    body = script.read_text()
    rollback, transaction = body.split("trap rollback 0 HUP INT TERM", 1)
    assert "SOURCE_MOVED=" not in body and "REPLACED=" not in body
    assert 'rm -rf "$SOURCE_DIR"' not in body
    checks = [
        'if [ "$SERVICE_STOPPED" = 1 ]', 'if [ -e "$BACKUP_SOURCE" ]', 'if [ -e "$SOURCE_DIR" ]',
        'if [ -e "$NEW_SOURCE" ] || [ -L "$NEW_SOURCE" ]', "rollback_failed 'ambiguous source layout'",
        'mv "$SOURCE_DIR" "$NEW_SOURCE"', 'mv "$BACKUP_SOURCE" "$SOURCE_DIR"',
        '"$SERVICE" start',
    ]
    assert [rollback.index(step) for step in checks] == sorted(rollback.index(step) for step in checks)
    assert transaction.index('rm -rf "$BACKUP_SOURCE"') < transaction.index("SERVICE_STOPPED=1")
    assert transaction.index('mv "$SOURCE_DIR" "$BACKUP_SOURCE"') < transaction.index('mv "$NEW_SOURCE" "$SOURCE_DIR"')


def executable(path, content):
    path.write_text("#!/bin/sh\nset -eu\n" + content)
    path.chmod(0o755)


@pytest.fixture
def upgrade_paths(tmp_path, monkeypatch):
    for name, filename in [("UPGRADE_SCRIPT", "upgrade.sh"), ("STATE_FILE", "state.json"), ("NEW_BINARY", "new")]:
        monkeypatch.setattr(upgrade, name, tmp_path / filename)
    monkeypatch.setattr(upgrade, "UPGRADE_DIR", tmp_path)
    binaries = tmp_path / "bin"
    binaries.mkdir()
    executable(binaries / "sleep", "exit 0\n")
    monkeypatch.setenv("PATH", f"{binaries}:/usr/bin:/bin")
    return tmp_path, binaries


@pytest.mark.parametrize("failure", [
    "none", "install", "stop", "replace", "start", "health", "rollback-stop", "rollback-start", "rollback-health",
])
@pytest.mark.runs_artifact
def test_systemd_upgrade_recovers_service_and_binary(upgrade_paths, monkeypatch, failure):
    root, binaries = upgrade_paths
    installed = root / "installed"
    installed.write_text("old")
    upgrade.NEW_BINARY.write_text("new")
    running = root / "running"
    running.touch()
    monkeypatch.setenv("FAIL_PHASE", failure)
    monkeypatch.setenv("TEST_ROOT", str(root))
    executable(binaries / "systemctl", '''
case "$1" in
  stop)
    if [ "$FAIL_PHASE" = rollback-stop ] && [ "$(cat "$TEST_ROOT/installed")" = new ]; then exit 1; fi
    rm -f "$TEST_ROOT/running"; [ "$FAIL_PHASE" != stop ] ;;
  start)
    if [ "$FAIL_PHASE" = start ] && [ "$(cat "$TEST_ROOT/installed")" = new ]; then exit 1; fi
    if [ "$FAIL_PHASE" = rollback-start ] && [ "$(cat "$TEST_ROOT/installed")" = old ]; then exit 1; fi
    touch "$TEST_ROOT/running" ;;
  is-active)
    [ -e "$TEST_ROOT/running" ] || exit 3
    [ "$FAIL_PHASE" != rollback-health ] || exit 1
    case "$FAIL_PHASE" in health|rollback-*) [ "$(cat "$TEST_ROOT/installed")" = old ] ;; esac ;;
esac
''')
    executable(binaries / "install", '''
[ "$FAIL_PHASE" != install ] || exit 1
exec /usr/bin/install "$@"
''')
    executable(binaries / "mv", '''
if [ "$FAIL_PHASE" = replace ] && [ "$3" = "$TEST_ROOT/installed" ] && [ "$(cat "$2")" = new ]; then exit 1; fi
exec /usr/bin/mv "$@"
''')
    upgrade.write_systemd_upgrade_script("link42-agent", installed)
    result = subprocess.run(["sh", str(upgrade.UPGRADE_SCRIPT)], capture_output=True, timeout=10)
    assert result.returncode == (0 if failure == "none" else 1), result.stderr
    assert installed.read_text() == ("new" if failure in {"none", "rollback-stop"} else "old")
    assert running.exists() == (failure != "rollback-start")
    expected = "failed" if failure.startswith("rollback-") else ("healthy" if failure == "none" else "rolled_back")
    assert json.loads(upgrade.STATE_FILE.read_text())["status"] == expected
    if failure == "rollback-stop":
        assert (root / "link42-agent.bak").read_text() == "old"
    assert not list(root.glob("installed.upgrade.*"))


@pytest.mark.parametrize("failure", [
    "none", "stop", "backup", "replace", "start", "health",
    "rollback-stop", "rollback-start", "rollback-health",
    "signal-after-backup", "signal-after-replace", "error-after-backup", "error-after-replace",
])
@pytest.mark.runs_artifact
def test_openwrt_upgrade_recovers_source_and_service(upgrade_paths, monkeypatch, failure):
    root, binaries = upgrade_paths
    source = root / "source"
    source.mkdir()
    (source / "version").write_text("old")
    staged = root / "staged"
    staged.mkdir()
    (staged / "version").write_text("new")
    running = root / "running"
    running.touch()
    monkeypatch.setenv("FAIL_PHASE", failure)
    monkeypatch.setenv("TEST_ROOT", str(root))
    service = binaries / "agent-service"
    executable(service, '''
case "$1" in
  stop)
    if [ "$FAIL_PHASE" = rollback-stop ] && [ "$(cat "$TEST_ROOT/source/version")" = new ]; then exit 1; fi
    rm -f "$TEST_ROOT/running"; [ "$FAIL_PHASE" != stop ] ;;
  start)
    if [ "$FAIL_PHASE" = start ] && [ "$(cat "$TEST_ROOT/source/version")" = new ]; then exit 1; fi
    if [ "$FAIL_PHASE" = rollback-start ] && [ "$(cat "$TEST_ROOT/source/version")" = old ]; then exit 1; fi
    touch "$TEST_ROOT/running" ;;
  status)
    [ -e "$TEST_ROOT/running" ] || exit 3
    [ "$FAIL_PHASE" != rollback-health ] || exit 1
    case "$FAIL_PHASE" in health|rollback-*) [ "$(cat "$TEST_ROOT/source/version")" = old ] ;; esac ;;
esac
''')
    executable(binaries / "mv", '''
if [ "$FAIL_PHASE" = backup ] && [ "$1" = "$TEST_ROOT/source" ]; then exit 1; fi
if [ "$FAIL_PHASE" = replace ] && [ "$1" = "$TEST_ROOT/staged" ]; then exit 1; fi
case "$FAIL_PHASE:$1:$2" in
  *-after-backup:"$TEST_ROOT/source":"$TEST_ROOT/.link42-agent-src.bak"|*-after-replace:"$TEST_ROOT/staged":"$TEST_ROOT/source")
    /usr/bin/mv "$@"
    case "$FAIL_PHASE" in
      signal-*) kill -TERM "$PPID"; exit 0 ;;
      *) exit 1 ;;
    esac
    ;;
esac
exec /usr/bin/mv "$@"
''')
    upgrade.write_openwrt_upgrade_script("link42-agent", source, staged, "0.6.21")
    content = upgrade.UPGRADE_SCRIPT.read_text().replace("'/etc/init.d/link42-agent'", upgrade.shell_quote(str(service)))
    upgrade.UPGRADE_SCRIPT.write_text(content)
    result = subprocess.run(["sh", str(upgrade.UPGRADE_SCRIPT)], capture_output=True, timeout=10)
    assert result.returncode == (0 if failure == "none" else 1), result.stderr
    assert (source / "version").read_text() == ("new" if failure in {"none", "rollback-stop"} else "old")
    assert running.exists() == (failure != "rollback-start")
    expected = "failed" if failure.startswith("rollback-") else ("healthy" if failure == "none" else "rolled_back")
    assert json.loads(upgrade.STATE_FILE.read_text())["status"] == expected
    if failure == "rollback-stop":
        assert (root / ".link42-agent-src.bak/version").read_text() == "old"


@pytest.mark.parametrize("reported", ["0.6.21", "0.6.210", "error: expected 0.6.21"])
@pytest.mark.runs_artifact
def test_binary_version_requires_exact_output(tmp_path, reported):
    binary = tmp_path / "agent"
    executable(binary, f"printf '%s\\n' {upgrade.shell_quote(reported)}\n")
    if reported == "0.6.21":
        upgrade.verify_binary_version(binary, "0.6.21", ["--version"])
    else:
        with pytest.raises(RuntimeError, match="version mismatch"):
            upgrade.verify_binary_version(binary, "0.6.21", ["--version"])


def test_state_write_replaces_symlink_without_overwriting_target(upgrade_paths):
    root, _ = upgrade_paths
    other = root / "other"
    other.write_text("keep")
    upgrade.STATE_FILE.symlink_to(other)
    upgrade.write_state({"status": "verified"})
    assert other.read_text() == "keep"
    assert json.loads(upgrade.STATE_FILE.read_text()) == {"status": "verified"}
    assert upgrade.STATE_FILE.stat().st_mode & 0o777 == 0o600
