"""升级文件、回执和协议边界。只检查文本、内存响应和临时文件，不运行升级产物。"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
import threading
from unittest.mock import Mock

import pytest

from link42_agent import main, upgrade
from link42_agent.commands import CommandResult
from link42_agent.config import AgentConfig


IDENTITY = {"target_version": "0.7.0", "upgrade_id": "ab" * 16}
CONFIG = AgentConfig("https://controller.test", 1, "credential-fixture")
VERSION_FILE = "packages/link42_common/version.py"
ENTRY = "apps/agent/link42_agent/main.py"
SOURCE = [(VERSION_FILE, b'AGENT_VERSION = "0.7.0"\n'), (ENTRY, b"# entry\n")]
ASSET = b"fixture data only"
PAYLOAD = {
    **IDENTITY,
    "sha256": hashlib.sha256(ASSET).hexdigest(),
    "size": len(ASSET),
    "binary_args": ["--version"],
    "download_url": f"{CONFIG.server_url}/api/agent/releases/0.7.0/download?platform=linux-x64",
}


@pytest.fixture()
def stage(tmp_path, monkeypatch):
    root = tmp_path / "upgrades"
    root.mkdir()
    binary = tmp_path / "local-agent"
    binary.write_bytes(b"previous version")
    monkeypatch.setenv("LINK42_AGENT_BIN", str(binary))
    monkeypatch.setenv("LINK42_INSTALL_DIR", str(tmp_path))
    monkeypatch.setattr(upgrade, "UPGRADE_ROOT", root)
    monkeypatch.setattr(upgrade, "UPGRADE_DIR", root)
    for name, filename in [
        ("NEW_BINARY", "agent.new"), ("NEW_SOURCE_ARCHIVE", "archive.tar.gz"),
        ("STATE_FILE", "state.json"), ("UPGRADE_SCRIPT", "upgrade.sh"),
    ]:
        monkeypatch.setattr(upgrade, name, root / filename)
    monkeypatch.setattr(upgrade, "OPENWRT_SOURCE_DIR", tmp_path / "source")
    monkeypatch.setattr(upgrade, "get_service_manager_name", lambda: "systemd")
    monkeypatch.setattr(upgrade, "_verify_running_service", Mock())
    monkeypatch.setattr(upgrade.shutil, "which", lambda name: "/usr/bin/systemd-run" if name == "systemd-run" else None)
    for name in ("run_bounded_command", "schedule_upgrade_script", "open_controller_asset"):
        monkeypatch.setattr(upgrade, name, Mock(side_effect=AssertionError("unexpected external action")))
    return root


def build_archive(path: Path, files) -> None:
    with tarfile.open(path, "w:gz") as archive:
        for name, content in files:
            member = tarfile.TarInfo(name)
            member.size = len(content)
            archive.addfile(member, io.BytesIO(content))


def fake_download(monkeypatch, data=ASSET):
    reply = io.BytesIO(data)
    reply.headers = {"Content-Length": str(len(data))}
    monkeypatch.setattr(upgrade, "open_controller_asset", Mock(return_value=reply))


def test_receipt_requires_a_real_id_and_only_exports_safe_fields(stage):
    assert upgrade.read_upgrade_receipt() is None
    for status in ("staged", "restarting", "healthy", "failed", "rolled_back"):
        upgrade.write_state({**IDENTITY, "status": status, "error": "credential-fixture", "source": "/private"})
        report = upgrade.read_upgrade_receipt()
        assert {k: report[k] for k in ("target_version", "upgrade_id", "status")} == {**IDENTITY, "status": status}
        assert "credential-fixture" not in str(report)
        assert "source" not in report
        assert ("error" in report) is (status in ("failed", "rolled_back"))
        assert upgrade.STATE_FILE.stat().st_mode & 0o777 == 0o600
    for invalid in [
        {"target_version": "0.7.0", "status": "healthy"}, {**IDENTITY, "status": "downloading"},
        {**IDENTITY, "status": []}, {**IDENTITY, "status": "healthy", "upgrade_id": "old"},
        {**IDENTITY, "status": "healthy", "target_version": "wrong\nversion"},
    ]:
        upgrade.write_state(invalid)
        assert upgrade.read_upgrade_receipt() is None
    for invalid_file in (b"\xff", b"not-json", b" " * 4097):
        upgrade.STATE_FILE.write_bytes(invalid_file)
        assert upgrade.read_upgrade_receipt() is None
    outside = stage.parent / "other"
    outside.write_text(json.dumps({**IDENTITY, "status": "healthy"}))
    upgrade.STATE_FILE.unlink()
    upgrade.STATE_FILE.symlink_to(outside)
    assert upgrade.read_upgrade_receipt() is None


def test_receipt_updates_on_next_poll_without_flushing_platform_cache(monkeypatch, stage):
    client = Mock()
    client.pending_task_reports = {}
    client.poll_link_monitors.return_value = []
    stop = threading.Event()
    snapshot = main.AgentSnapshot(["agent.self_upgrade"], {"arch": "x86_64"})
    monkeypatch.setattr(main, "cached_agent_snapshot", lambda: snapshot)
    monkeypatch.setattr(main, "get_hostname", lambda: "node")
    monkeypatch.setattr(main, "AgentClient", lambda _: client)
    monkeypatch.setattr(main, "sleep_with_jitter", Mock())
    upgrade.write_state({**IDENTITY, "status": "restarting"})
    statuses = []

    def poll(capabilities, platform):
        statuses.append(platform["agent_upgrade"]["status"])
        assert capabilities == ["agent.self_upgrade"]
        if len(statuses) == 1:
            upgrade.write_state({**IDENTITY, "status": "healthy"})
        else:
            stop.set()
        return []

    client.poll_tasks.side_effect = poll
    main.run_agent(CONFIG, stop)
    assert statuses == ["restarting", "healthy"]
    assert snapshot.platform == {"arch": "x86_64"}
    client.register.assert_called_once()
    assert client.register.call_args.args[2]["agent_upgrade"]["status"] == "restarting"
    starting = main.AgentSnapshot(snapshot.capabilities, client.register.call_args.args[2])
    main.send_heartbeat(client, starting)
    assert client.heartbeat.call_args.args[1]["agent_upgrade"]["status"] == "healthy"
    assert starting.platform["agent_upgrade"]["status"] == "restarting"


@pytest.mark.parametrize("overrides", [
    {"download_url": "https://other.test/api/agent/releases/0.7.0/download?platform=linux-x64"},
    {"download_url": "http://controller.test/api/agent/releases/0.7.0/download?platform=linux-x64"},
    {"download_url": "https://controller.test/api/agent/releases/0.7.1/download?platform=linux-x64"},
    {"download_url": PAYLOAD["download_url"] + "&redirect=elsewhere"},
    {"download_url": PAYLOAD["download_url"] + "#extra"},
    {"target_version": "bad"}, {"upgrade_id": "broken"}, {"sha256": "a" * 63},
    {"binary_args": ["--version", "--other"]}, {"binary_args": []}, {"install_path": "/bin/test"},
])
def test_invalid_release_metadata_is_rejected_before_staging(stage, overrides):
    with pytest.raises(ValueError):
        upgrade.self_upgrade({**PAYLOAD, **overrides}, CONFIG)
    assert list(stage.iterdir()) == []


def test_old_controller_without_upgrade_id_remains_supported(stage):
    request = PAYLOAD.copy()
    del request["upgrade_id"]
    assert upgrade.self_upgrade(request, CONFIG, dry_run=True)["status"] == "staged"
    assert list(stage.iterdir()) == []


@pytest.mark.parametrize("dry_run", [True, False])
def test_systemd_without_transient_unit_fails_before_downloading(stage, monkeypatch, dry_run):
    monkeypatch.setattr(upgrade.shutil, "which", lambda name: None)
    with pytest.raises(RuntimeError, match="systemd-run.*手动覆盖安装"):
        upgrade.self_upgrade(PAYLOAD, CONFIG, dry_run=dry_run)
    assert not list(stage.iterdir())
    upgrade.open_controller_asset.assert_not_called()
    upgrade.schedule_upgrade_script.assert_not_called()


@pytest.mark.parametrize("scheduler,libc", [(False, "glibc"), (True, "glibc"), (True, "musl")])
def test_systemd_capability_requires_scheduler_and_binary_mode(monkeypatch, scheduler, libc):
    monkeypatch.setattr(main, "get_agent_platform", lambda: {"service_manager": "systemd", "libc": libc})
    monkeypatch.setattr(main, "refresh_gre_probes", Mock())
    monkeypatch.setattr(main, "gre_runtime_supported", lambda: False)
    monkeypatch.setattr(main, "node_plugin_capabilities", lambda **_: [])
    monkeypatch.setattr(main.shutil, "which", lambda name: "/bin/systemd-run" if scheduler and name == "systemd-run" else None)
    snapshot = main.collect_agent_snapshot()
    assert snapshot.platform["has_systemd_run"] is scheduler
    assert ("agent.self_upgrade" in snapshot.capabilities) is (scheduler and libc == "glibc")


def test_unverified_download_is_never_marked_executable(stage, monkeypatch):
    fake_download(monkeypatch)
    with pytest.raises(RuntimeError, match="sha256 mismatch"):
        upgrade.self_upgrade({**PAYLOAD, "sha256": "0" * 64}, CONFIG)
    assert upgrade.NEW_BINARY.stat().st_mode & 0o777 == 0o600
    assert upgrade.read_upgrade_receipt()["status"] == "failed"
    upgrade.run_bounded_command.assert_not_called()
    upgrade.schedule_upgrade_script.assert_not_called()


@pytest.mark.parametrize("mode", ["binary", "source"])
def test_staging_completes_before_dispatch_and_keeps_newer_state(stage, monkeypatch, mode):
    source = upgrade.OPENWRT_SOURCE_DIR
    payload = {**PAYLOAD, "upgrade_mode": mode}
    if mode == "binary":
        fake_download(monkeypatch)
        monkeypatch.setattr(upgrade, "run_bounded_command", Mock(return_value=CommandResult(0, "0.7.0\n", "")))
    else:
        for name, _ in SOURCE:
            path = source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("# old\n")
        archive = stage.parent / "fixture.tgz"
        build_archive(archive, SOURCE)
        data = archive.read_bytes()
        payload.update(sha256=hashlib.sha256(data).hexdigest(), size=len(data),
                       download_url=PAYLOAD["download_url"].replace("linux-x64", "openwrt-source"))
        fake_download(monkeypatch, data)
        monkeypatch.setattr(upgrade, "get_service_manager_name", lambda: "openwrt-uci")

    def dispatch(manager, ticket):
        assert manager == ("systemd" if mode == "binary" else "openwrt-uci")
        assert (stage / ".link42-upgrade.lock" / ticket).is_dir()
        assert (stage.parent / ".link42-install.lock").is_dir()
        assert upgrade.read_upgrade_receipt() == {**IDENTITY, "status": "staged"}
        script = upgrade.UPGRADE_SCRIPT.read_text()
        assert upgrade.UPGRADE_SCRIPT.stat().st_mode & 0o777 == 0o700
        assert CONFIG.token not in script
        assert "umask 077" in script and "set -C" in script and 'mv -f "$STATE_FILE.tmp.$$" "$STATE_FILE"' in script
        assert '"upgrade_id":"' + IDENTITY["upgrade_id"] + '"' in script
        assert '"target_version":"0.7.0"' in script
        assert "write_state restarting" in script and "write_state healthy" in script
        assert "write_state rolled_back" in script and "write_state failed" in script
        assert f'[ "${{1:-}}" = \'{ticket}\' ] || exit 1' in script
        assert script.index("rmdir ") < script.index("trap rollback")
        assert script.index("write_state healthy") < script.rindex("release_locks")
        upgrade.write_state({**IDENTITY, "status": "restarting"})

    monkeypatch.setattr(upgrade, "schedule_upgrade_script", dispatch)
    result = upgrade.self_upgrade(payload, CONFIG)
    assert result["status"] == "staged"
    assert upgrade.read_upgrade_receipt()["status"] == "restarting"
    if mode == "binary":
        upgrade.run_bounded_command.assert_called_once_with(
            [str(upgrade.NEW_BINARY), "--version"], timeout=15, output_limit=64 * 1024,
        )
    else:
        assert (source / ENTRY).read_text() == "# old\n"
        assert (source.parent / ".link42-agent-src.new" / ENTRY).read_bytes() == SOURCE[1][1]
        upgrade.run_bounded_command.assert_not_called()


@pytest.mark.parametrize("reported", ["0.7.1", "0.7.00", "unexpected 0.7.0"])
def test_wrong_version_is_never_dispatched(stage, monkeypatch, reported):
    fake_download(monkeypatch)
    monkeypatch.setattr(upgrade, "run_bounded_command", Mock(return_value=CommandResult(0, reported, "")))
    with pytest.raises(RuntimeError, match="version mismatch"):
        upgrade.self_upgrade(PAYLOAD, CONFIG)
    assert upgrade.read_upgrade_receipt()["status"] == "failed"
    upgrade.schedule_upgrade_script.assert_not_called()


@pytest.mark.parametrize("files,expected", [
    (SOURCE + [("../other", b"")], "unsafe"),
    (SOURCE + [("./" + ENTRY, b"")], "duplicate"),
    (SOURCE + [("a/" * 40 + "leaf", b"")], "unsafe"),
    (SOURCE[:1], "entry point"),
    ([(VERSION_FILE, b'# AGENT_VERSION = "0.7.0"\n'), SOURCE[1]], "version mismatch"),
    ([(VERSION_FILE, SOURCE[0][1] * 2), SOURCE[1]], "version mismatch"),
])
def test_unexpected_archive_preserves_previous_staged_source(tmp_path, files, expected):
    archive = tmp_path / "source.tgz"
    build_archive(archive, files)
    staged = tmp_path / "staged"
    staged.mkdir()
    (staged / "old").write_text("preserved")
    with pytest.raises(RuntimeError, match=expected):
        upgrade.extract_source_archive(archive, staged, "0.7.0")
    assert (staged / "old").read_text() == "preserved"
    assert not list(tmp_path.glob(".link42-stage-*"))
    assert not (tmp_path / "other").exists()


@pytest.mark.parametrize("limit", ["MAX_SOURCE_MEMBERS", "MAX_SOURCE_BYTES"])
def test_archive_limits_are_checked_during_extraction(tmp_path, monkeypatch, limit):
    archive = tmp_path / "source.tgz"
    build_archive(archive, SOURCE)
    monkeypatch.setattr(upgrade, limit, 1)
    with pytest.raises(RuntimeError, match="safety limits"):
        upgrade.extract_source_archive(archive, tmp_path / "staged", "0.7.0")
    assert not (tmp_path / "staged").exists()


def test_source_dir_cannot_overlap_staging_or_be_an_unrelated_directory(stage, monkeypatch):
    source = upgrade.OPENWRT_SOURCE_DIR
    source.mkdir()
    with pytest.raises(RuntimeError):
        upgrade._validate_upgrade_paths(source)
    for name, _ in SOURCE:
        path = source / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
    monkeypatch.setattr(upgrade, "UPGRADE_DIR", source / "nested")
    with pytest.raises(ValueError, match="overlaps"):
        upgrade._validate_upgrade_paths(source)
    monkeypatch.setattr(upgrade, "__file__", str(source / "src/apps/agent/link42_agent/upgrade.py"))
    assert upgrade._default_source_dir() == source / "src"


def test_legacy_install_hint_cannot_override_local_agent_path(stage, monkeypatch):
    local = stage.parent / "local-agent"
    legacy = {"install_path": "/usr/local/bin/link42-agent"}
    assert upgrade._local_binary_path(legacy, dry_run=False) == local
    with pytest.raises(ValueError, match="unsupported agent install path"):
        upgrade._local_binary_path({"install_path": str(local)}, dry_run=False)
    monkeypatch.setattr(upgrade.sys, "frozen", True, raising=False)
    with pytest.raises(RuntimeError, match="running executable"):
        upgrade._local_binary_path(legacy, dry_run=False)


@pytest.mark.parametrize("kind", ["symlink", "symlink-parent", "directory", "relative", "staging", "missing"])
def test_unsafe_agent_path_fails_before_download(stage, monkeypatch, kind):
    local = stage.parent / "local-agent"
    link = stage.parent / "linked"
    link.symlink_to(local if kind != "symlink-parent" else stage.parent)
    value = {
        "symlink": link, "symlink-parent": link / local.name, "directory": stage.parent,
        "relative": Path("local-agent"), "staging": upgrade.NEW_BINARY, "missing": stage.parent / "missing",
    }[kind]
    monkeypatch.setenv("LINK42_AGENT_BIN", str(value))
    with pytest.raises((ValueError, RuntimeError)):
        upgrade.self_upgrade(PAYLOAD, CONFIG)
    assert not list(stage.iterdir())
    assert local.read_bytes() == b"previous version"
    upgrade.open_controller_asset.assert_not_called()


def test_hardlinked_binary_cannot_be_a_shared_install_target(stage, monkeypatch):
    binary = stage.parent / "local-agent"
    os.link(binary, stage.parent / "other-agent")
    with pytest.raises(RuntimeError, match="binary is missing or invalid"):
        upgrade.self_upgrade(PAYLOAD, CONFIG)
    assert not list(stage.iterdir())
    upgrade.open_controller_asset.assert_not_called()


def test_instance_paths_include_the_literal_name_and_preserve_default_locations(tmp_path):
    service_names = ["link42-agent", "link42-agent.service", "node", "node.timer", "node.socket", "node.service"]
    roots = [upgrade._instance_directory(tmp_path, name) for name in service_names]
    assert roots[0] == tmp_path
    assert roots[1:] == [tmp_path / "instances" / name for name in service_names[1:]]
    for filename in ("link42-agent.new", "link42-agent.bak", "upgrade.sh", "upgrade-state.json"):
        assert len({root / filename for root in roots}) == len(service_names)
    source_paths = [upgrade._source_paths(tmp_path / "src", name) for name in service_names]
    assert source_paths[0] == (tmp_path / ".link42-agent-src.new", tmp_path / ".link42-agent-src.bak")
    assert len({path for paths in source_paths for path in paths}) == 2 * len(service_names)


@pytest.mark.parametrize("output,returncode,truncated,accepted", [
    ("MainPID=42\n", 0, False, True),
    ("MainPID=43\n", 0, False, False),
    ("MainPID=0", 0, False, False),
    ("MainPID=42\nMainPID=44", 0, False, False),
    ("MainPID=42\n", 1, False, False),
    ("MainPID=42\n", 0, True, False),
])
def test_systemd_service_must_control_this_process(tmp_path, monkeypatch, output, returncode, truncated, accepted):
    command = Mock(return_value=CommandResult(returncode, output, "", truncated))
    monkeypatch.setattr(upgrade, "run_bounded_command", command)
    monkeypatch.setattr(upgrade.os, "getpid", lambda: 42)
    if accepted:
        upgrade._verify_running_service("systemd", "node.timer", tmp_path / "agent")
    else:
        with pytest.raises(RuntimeError, match="LINK42_AGENT_SERVICE_NAME"):
            upgrade._verify_running_service("systemd", "node.timer", tmp_path / "agent")
    command.assert_called_once_with(
        ["systemctl", "show", "--property=MainPID", "node.timer.service"], timeout=10, output_limit=4096,
    )


@pytest.mark.parametrize("matches", [False, True])
def test_frozen_bootloader_must_be_the_registered_program(tmp_path, monkeypatch, matches):
    binary = tmp_path / "agent"
    command = Mock(return_value=CommandResult(0, "MainPID=1234\n", ""))
    monkeypatch.setattr(upgrade, "run_bounded_command", command)
    monkeypatch.setattr(upgrade.sys, "frozen", True, raising=False)
    monkeypatch.setattr(upgrade.os, "getpid", lambda: 1235)
    monkeypatch.setattr(upgrade.os, "getppid", lambda: 1234)
    same = Mock(return_value=matches)
    monkeypatch.setattr(upgrade.os.path, "samefile", same)
    if matches:
        upgrade._verify_running_service("systemd", "node.service", binary)
    else:
        with pytest.raises(RuntimeError, match="LINK42_AGENT_SERVICE_NAME"):
            upgrade._verify_running_service("systemd", "node.service", binary)
    same.assert_called_once_with("/proc/1234/exe", binary)
    assert command.call_args.args[0][-1] == "node.service.service"


@pytest.mark.parametrize("variant", ["valid", "wrong-program", "duplicate", "wrong-env", "not-procd", "wrong-source"])
def test_procd_service_must_match_the_installer_paths(tmp_path, monkeypatch, variant):
    monkeypatch.setattr(upgrade, "OPENWRT_INIT_DIR", tmp_path)
    root = tmp_path / ("other" if variant == "wrong-source" else "src")
    monkeypatch.setattr(upgrade, "__file__", str(root / "apps/agent/link42_agent/upgrade.py"))
    binary = tmp_path / "program's bin"
    settings = tmp_path / "node settings"
    monkeypatch.setenv("LINK42_AGENT_BIN", str(binary))
    monkeypatch.setenv("LINK42_ENV_DIR", str(settings))
    env_path = settings / ("other.env" if variant == "wrong-env" else "agent.env")
    command = upgrade.shell_quote(str(binary if variant != "wrong-program" else tmp_path / "other"))
    lines = [
        "USE_PROCD=" + ("0" if variant == "not-procd" else "1"),
        "AGENT_ENV_FILE=" + upgrade.shell_quote(str(env_path)),
        f"  procd_set_param command {command}",
    ]
    if variant == "duplicate":
        lines.append(f"procd_set_param  command {command}")
    (tmp_path / "node.service").write_text("\n".join(lines))
    if variant == "valid":
        upgrade._verify_running_service("openwrt-uci", "node.service", tmp_path / "src")
    else:
        with pytest.raises(RuntimeError, match="OpenWrt|LINK42_AGENT_SOURCE_DIR"):
            upgrade._verify_running_service("openwrt-uci", "node.service", tmp_path / "src")


def _prepare_binary(monkeypatch):
    fake_download(monkeypatch)
    monkeypatch.setattr(upgrade, "run_bounded_command", Mock(return_value=CommandResult(0, "0.7.0\n", "")))


@pytest.mark.parametrize("busy", ["workspace", "install", "binary"])
def test_competing_upgrade_never_overwrites_an_existing_transaction(stage, busy):
    upgrade.write_state({**IDENTITY, "status": "restarting"})
    upgrade.NEW_BINARY.write_bytes(ASSET)
    upgrade.UPGRADE_SCRIPT.write_text("existing transaction")
    shared = {
        "workspace": stage / ".link42-upgrade.lock",
        "install": stage.parent / ".link42-install.lock",
        "binary": stage.parent / ".local-agent.link42-install.lock",
    }
    shared[busy].mkdir()
    with pytest.raises(RuntimeError, match="安装或升级已在进行"):
        upgrade.self_upgrade({**PAYLOAD, "upgrade_id": "ef" * 16}, CONFIG)
    assert upgrade.read_upgrade_receipt() == {**IDENTITY, "status": "restarting"}
    assert upgrade.NEW_BINARY.read_bytes() == ASSET
    assert upgrade.UPGRADE_SCRIPT.read_text() == "existing transaction"
    assert [name for name, path in shared.items() if path.exists()] == [busy]
    upgrade.open_controller_asset.assert_not_called()


def test_binary_lock_is_shared_across_independent_install_and_work_directories(stage, monkeypatch):
    binary = stage.parent / "local-agent"
    first = upgrade._acquire_upgrade_locks(binary, source=False)
    next_root = stage.parent / "second"
    next_root.mkdir()
    next_stage = next_root / "upgrades"
    next_stage.mkdir()
    monkeypatch.setattr(upgrade, "UPGRADE_DIR", next_stage)
    monkeypatch.setenv("LINK42_INSTALL_DIR", str(next_root))
    with pytest.raises(RuntimeError, match=r"local-agent\.link42-install\.lock"):
        upgrade._acquire_upgrade_locks(binary, source=False)
    assert list(next_root.iterdir()) == [next_stage]
    assert not list(next_stage.iterdir())
    assert first.ticket.is_dir()
    assert first.cancel() is True
    first.release()
    other = upgrade._acquire_upgrade_locks(binary, source=False)
    assert other.ticket.name != first.ticket.name
    assert other.cancel()
    other.release()


def test_concurrent_requests_can_only_reserve_and_consume_one_ticket(stage):
    workers = 8
    ready = threading.Barrier(workers, timeout=10)

    def reserve():
        ready.wait()
        try:
            return upgrade._acquire_upgrade_locks(stage.parent / "local-agent", source=False)
        except RuntimeError as exc:
            assert "安装或升级已在进行" in str(exc)
            return None

    with ThreadPoolExecutor(max_workers=workers) as pool:
        jobs = [pool.submit(reserve) for _ in range(workers)]
        winners = [result for job in jobs if (result := job.result()) is not None]
        assert len(winners) == 1
        winner = winners[0]
        assert winner.ticket.is_dir()
        claims = [pool.submit(winner.cancel) for _ in range(workers)]
        assert sum(job.result() for job in claims) == 1
        winner.release()
    assert not list(stage.parent.rglob("*.lock"))


def test_new_request_cannot_replace_a_dispatched_script_before_handoff(stage, monkeypatch):
    _prepare_binary(monkeypatch)
    dispatch = Mock()
    monkeypatch.setattr(upgrade, "schedule_upgrade_script", dispatch)
    upgrade.self_upgrade(PAYLOAD, CONFIG)
    ticket = stage / ".link42-upgrade.lock" / dispatch.call_args.args[1]
    assert ticket.is_dir()
    script = upgrade.UPGRADE_SCRIPT.read_bytes()
    with pytest.raises(RuntimeError, match="安装或升级已在进行"):
        upgrade.self_upgrade({**PAYLOAD, "upgrade_id": "cc" * 16}, CONFIG)
    assert upgrade.UPGRADE_SCRIPT.read_bytes() == script
    assert upgrade.read_upgrade_receipt() == {**IDENTITY, "status": "staged"}
    dispatch.assert_called_once()
    upgrade.open_controller_asset.assert_called_once()


@pytest.mark.parametrize("taken", [False, True])
def test_scheduler_timeout_is_resolved_by_atomic_handoff(stage, monkeypatch, taken):
    _prepare_binary(monkeypatch)

    def timeout(manager, ticket):
        if taken:
            (stage / ".link42-upgrade.lock" / ticket).rmdir()
            upgrade.write_state({**IDENTITY, "status": "restarting"})
        raise subprocess.TimeoutExpired("scheduler", 15)

    monkeypatch.setattr(upgrade, "schedule_upgrade_script", timeout)
    with pytest.raises(subprocess.TimeoutExpired):
        upgrade.self_upgrade(PAYLOAD, CONFIG)
    assert upgrade.read_upgrade_receipt()["status"] == ("restarting" if taken else "failed")
    assert (stage / ".link42-upgrade.lock").exists() is taken
    assert (stage.parent / ".link42-install.lock").exists() is taken
    assert (stage.parent / ".local-agent.link42-install.lock").exists() is taken


@pytest.mark.parametrize("source", [False, True])
def test_registered_installation_owner_must_match_before_the_first_write(stage, source):
    marker = stage.parent / ".link42-agent-owner"
    marker.write_text("another.service\n")
    path = stage.parent / ("source" if source else "local-agent")
    with pytest.raises(RuntimeError, match="其他 Agent 服务"):
        upgrade._acquire_upgrade_locks(path, source=source)
    assert marker.read_text() == "another.service\n"
    assert not list(stage.parent.rglob("*.lock"))
    marker.write_text(f"{upgrade.AGENT_SERVICE_NAME}\n")
    reserved = upgrade._acquire_upgrade_locks(path, source=source)
    assert reserved.cancel()
    reserved.release()


def test_aliasing_another_instances_workspace_preserves_its_receipt_and_files(stage, monkeypatch):
    binary = stage.parent / "local-agent"
    first = upgrade._acquire_upgrade_locks(binary, source=False)
    marker = stage / ".link42-upgrade-owner"
    assert marker.read_text() == "link42-agent\n"
    assert marker.stat().st_mode & 0o777 == 0o600
    upgrade.write_state({**IDENTITY, "status": "healthy"})
    assert first.cancel()
    first.release()
    monkeypatch.setattr(upgrade, "AGENT_SERVICE_NAME", "link42-agent.service")
    assert upgrade.read_upgrade_receipt() is None
    with pytest.raises(ValueError, match="LINK42_AGENT_UPGRADE_DIR"):
        upgrade.self_upgrade(PAYLOAD, CONFIG)
    assert not list(stage.parent.rglob("*.lock"))
    upgrade.open_controller_asset.assert_not_called()
    monkeypatch.setattr(upgrade, "AGENT_SERVICE_NAME", "link42-agent")
    assert upgrade.read_upgrade_receipt() == {**IDENTITY, "status": "healthy"}


@pytest.mark.parametrize("name", [".link42-agent-src.new", ".link42-agent-src.bak"])
def test_unrecognized_source_work_tree_cannot_be_deleted(stage, monkeypatch, name):
    source = upgrade.OPENWRT_SOURCE_DIR
    for filename, _ in SOURCE:
        path = source / filename
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
    private = source.parent / name / "keep"
    private.parent.mkdir()
    private.write_text("unrelated")
    monkeypatch.setattr(upgrade, "get_service_manager_name", lambda: "openwrt-uci")
    with pytest.raises(RuntimeError, match="invalid Agent source"):
        upgrade.self_upgrade({**PAYLOAD, "upgrade_mode": "source"}, CONFIG)
    assert private.read_text() == "unrelated"
    upgrade.open_controller_asset.assert_not_called()


@pytest.mark.parametrize("mounted", ["source", ".link42-agent-src.new", ".link42-agent-src.bak"])
def test_source_upgrade_rejects_mounts_before_extraction_or_backup(stage, monkeypatch, mounted):
    source = upgrade.OPENWRT_SOURCE_DIR
    for name, _ in SOURCE:
        path = source / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
    monkeypatch.setattr(Path, "is_mount", lambda path: path == source.parent / mounted)
    monkeypatch.setattr(upgrade, "get_service_manager_name", lambda: "openwrt-uci")
    with pytest.raises(ValueError, match="atomic renames|mount point"):
        upgrade.self_upgrade({**PAYLOAD, "upgrade_mode": "source"}, CONFIG)
    upgrade.open_controller_asset.assert_not_called()
    assert not list(stage.iterdir())
