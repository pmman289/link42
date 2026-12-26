"""发布清单、升级计划和领取校验。仅使用临时目录、SQLite 和不可执行的测试数据。"""

import json
from pathlib import Path

import pytest
from control_fixtures import IDENTITY, UPGRADE_PLATFORM, prepare_upgrade_release
from control_fixtures import db as db
from fastapi import HTTPException
from link42_api import agent_releases, models, schemas
from link42_api.config import settings
from link42_api.routes import agent, upgrades
from link42_api.system_settings import SETTING_CONTROLLER_URL, set_setting

TARGET = "0.7.1"


@pytest.fixture
def release(db, tmp_path, monkeypatch):
    db.get(models.Node, 1).agent_version = "0.7.0"
    prepare_upgrade_release(db, tmp_path, monkeypatch, TARGET)
    db.commit()
    return Path(settings.agent_release_dir) / "manifest.json"


def add_assets(release, *keys):
    manifest = json.loads(release.read_text())
    assets = manifest["releases"][TARGET]["assets"]
    for key in keys:
        assets[key] = {**assets["linux-x64"], "install_mode": "source" if key == "openwrt-source" else "binary"}
    release.write_text(json.dumps(manifest))
    return manifest


def poll(db, **changes):
    body = schemas.AgentPollRequest(**IDENTITY, **changes)
    return agent.agent_poll(body, db).tasks


def queue(db, force=False):
    result = upgrades.request_agent_upgrade(1, schemas.AgentUpgradeRequest(force=force), db)
    assert result.status == "pending"
    return db.get(models.AgentTask, result.task_id)


@pytest.mark.parametrize("protocol", [0, 2])
def test_incompatible_release_protocol_blocks_manual_and_remote_upgrades(db, release, protocol):
    manifest = json.loads(release.read_text())
    manifest["releases"][TARGET]["protocol_version"] = protocol
    release.write_text(json.dumps(manifest))
    for force in (False, True):
        plan = upgrades.get_agent_upgrade_plan(1, db=db, force=force)
        assert plan.upgrade_mode == "unavailable" and "协议" in plan.reason
        assert plan.manual_command is None and plan.matched_asset is None
        with pytest.raises(HTTPException) as error:
            queue(db, force=force)
        assert error.value.status_code == 409
    db.get(models.Node, 1).agent_version = "0.6.28"
    plan = agent_releases.build_agent_upgrade_plan(db.get(models.Node, 1), db)
    assert plan.upgrade_mode == "unavailable" and plan.manual_command is None


def test_poll_rechecks_explicit_protocol_after_release_is_replaced(db, release):
    manifest = json.loads(release.read_text())
    version = manifest["releases"][TARGET]
    version["protocol_version"] = 1
    release.write_text(json.dumps(manifest))
    task = queue(db)
    version["protocol_version"] = 2
    release.write_text(json.dumps(manifest))
    assert not poll(db)
    assert task.status == "failed" and task.started_at is None
    assert "协议" in task.result["error"]


@pytest.mark.parametrize("protocol", [True, "1", 1.0])
def test_protocol_version_must_be_an_integer_when_supplied(release, protocol):
    manifest = json.loads(release.read_text())
    manifest["releases"][TARGET]["protocol_version"] = protocol
    release.write_text(json.dumps(manifest))
    with pytest.raises(HTTPException) as error:
        agent_releases.load_agent_release_manifest()
    assert error.value.status_code == 500


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("arch,version,expected", [
    ("x86_64", "2.9", "linux-x64-glibc2.9"),
    ("AMD64", "2.28", "linux-x64-glibc2.28"),
    ("x64", "2.30", "linux-x64-glibc2.28"),
    ("x86_64", "2.31.1", "linux-x64-glibc2.31"),
    ("amd64", "2.100", "linux-x64-glibc2.31"),
    ("aarch64", "2.31", "linux-arm64-glibc2.27"),
    ("arm64", "2.36", "linux-arm64-glibc2.27"),
    ("arm", "2.36", None),
    ("x86", "2.36", None),
    ("x64", "2.8", None),
    ("x64", "2.31-extra", None),
    ("x64", "2." + "8" * 6000, None),
])
def test_highest_compatible_glibc_ignores_manifest_order_and_similar_keys(reverse, arch, version, expected):
    keys = [
        "linux-x64", "linux-x64-glibc2.31", "linux-x64-glibc", "linux-x64-glibc2.9",
        "linux-x64-glibc2.28", "linux-x64-glibc2.30-debug", "linux-x64x-glibc2.30",
        "linux-arm64-glibc2.27", "linux-x86_64-glibc2.32", "other-x64-glibc2.30",
    ]
    assets = {key: {"path": key} for key in (reversed(keys) if reverse else keys)}
    node = models.Node(agent_platform={"os": "Linux", "arch": arch, "libc": "glibc", "libc_version": version})
    key, asset = agent_releases.select_agent_release_asset(node, {"assets": assets})
    assert key == expected
    assert asset == (assets[expected] if expected else None)


@pytest.mark.parametrize("platform", [
    {"os": "windows"}, {"os": "darwin"}, {"arch": "x64-glibc2.31"}, {"arch": "x86"},
    {"libc": "uClibc"}, {"arch": "aarch64"}, {"glibc": "2.28"},
])
def test_generic_alias_never_bypasses_platform_or_glibc_requirements(db, release, platform):
    add_assets(release, "linux-x64-glibc2.31", "openwrt-source")
    db.get(models.Node, 1).agent_platform = {**UPGRADE_PLATFORM, **platform}
    db.commit()
    plan = upgrades.get_agent_upgrade_plan(1, db=db)
    assert plan.upgrade_mode == "unavailable"
    assert plan.manual_command is None
    with pytest.raises(HTTPException) as error:
        queue(db, force=True)
    assert error.value.status_code == 409


@pytest.mark.parametrize("arch", ["x86_64", "arm64", "aarch64"])
@pytest.mark.parametrize("service", ["openrc", "systemd"])
def test_musl_uses_manual_source_installer_on_all_linux_architectures(db, release, arch, service):
    add_assets(release, "linux-x64-glibc2.31", "openwrt-source")
    node = db.get(models.Node, 1)
    node.agent_platform = {**UPGRADE_PLATFORM, "libc": "musl", "arch": arch, "service_manager": service}
    db.commit()
    plan = upgrades.get_agent_upgrade_plan(1, db=db)
    assert plan.upgrade_mode == "manual" and "源码" in plan.reason
    assert "sudo env" in plan.manual_command
    assert f"LINK42_AGENT_VERSION={TARGET}" in plan.manual_command
    with pytest.raises(HTTPException) as error:
        queue(db, force=True)
    assert error.value.status_code == 409


def test_no_binary_fallback_on_alpine_when_source_asset_is_missing(db, release):
    node = db.get(models.Node, 1)
    node.agent_platform = {**UPGRADE_PLATFORM, "distro_id": "alpine"}
    plan = agent_releases.build_agent_upgrade_plan(node, db, force=True)
    assert plan.upgrade_mode == "unavailable" and "openwrt-source" in plan.reason
    assert plan.manual_command is None


@pytest.mark.parametrize("platform", [
    {}, {"service_manager": "systemd"}, {"arch": "x86_64", "service_manager": "systemd"},
    {**UPGRADE_PLATFORM, "has_systemd_run": False},
])
def test_manual_fallback_for_unknown_old_platform_and_missing_scheduler(db, release, platform):
    add_assets(release, "linux-x64-glibc2.31")
    node = db.get(models.Node, 1)
    node.agent_platform = platform
    plan = agent_releases.build_agent_upgrade_plan(node, db)
    assert plan.upgrade_mode == "manual" and plan.manual_command
    if "has_systemd_run" in platform:
        assert "systemd-run" in plan.reason


@pytest.mark.parametrize("current,target", [("0.6.13", "0.6.14"), ("0.7.0", TARGET)])
def test_old_agent_service_capability_and_explicit_glibc_version_remain_compatible(
    db, tmp_path, monkeypatch, current, target,
):
    prepare_upgrade_release(db, tmp_path, monkeypatch, target)
    node = db.get(models.Node, 1)
    node.agent_version = current
    node.agent_capabilities = [*node.agent_capabilities, "service:systemd"]
    node.agent_platform = {"arch": "amd64", "glibc": "2.31"}
    plan = agent_releases.build_agent_upgrade_plan(node, db)
    if current == "0.6.13":
        assert plan.upgrade_mode == "manual" and plan.manual_command and "旧版 systemd" in plan.reason
    else:
        assert plan.upgrade_mode == "self_upgrade" and plan.matched_platform == "linux-x64"


def test_legacy_task_without_version_snapshot_cannot_force_downgrade(db, release):
    task = queue(db)
    task.payload = {key: value for key, value in {**task.payload, "force": True}.items() if key != "current_version"}
    db.commit()
    assert not poll(db, agent_version="0.8.0")
    assert task.status == "failed"


def test_older_compatible_bin_cannot_use_a_newer_manual_installer_alias(db, release):
    manifest = add_assets(release, "linux-x64-glibc2.31", "linux-x64-glibc2.28")
    assets = manifest["releases"][TARGET]["assets"]
    assets["linux-x64-glibc2.28"]["sha256"] = "a" * 64
    release.write_text(json.dumps(manifest))
    node = db.get(models.Node, 1)
    node.agent_platform = {**UPGRADE_PLATFORM, "glibc": "2.28"}
    plan = agent_releases.build_agent_upgrade_plan(node, db)
    assert plan.upgrade_mode == "self_upgrade" and plan.matched_platform == "linux-x64-glibc2.28"
    assert plan.manual_command is None


@pytest.mark.parametrize("url", ["https://example.org:8443", "http://[2001:db8::2]:8080"])
@pytest.mark.parametrize("manager", ["openwrt-uci", "systemd"])
def test_manual_commands_require_an_entire_download_before_invocation(db, url, manager):
    node = db.get(models.Node, 1)
    node.agent_platform = {"service_manager": manager}
    set_setting(db, SETTING_CONTROLLER_URL, url + "/")
    db.flush()
    command = agent_releases.build_agent_manual_upgrade_command(node, TARGET, db)
    assert "|" not in command
    assert "LINK42_AGENT_TOKEN" not in command and "LINK42_NODE_ID" not in command
    assert ("sudo env" in command) is (manager == "systemd")
    assert command.startswith("(umask 077 && installer=$(mktemp /tmp/link42-agent.XXXXXX) &&")
    assert """trap 'rm -f "$installer"' 0 && trap 'exit 1' HUP INT TERM &&""" in command
    assert f"code=$(curl -qfsS --max-redirs 0 --globoff --proto '={url.split(':')[0]}'" in command
    assert "--max-filesize 1048576" in command
    assert f"""-o "$installer" -w '%{{http_code}}' '{url}/sh/link42-agent.sh') &&""" in command
    assert '[ "$code" = 200 ] && [ -s "$installer" ] && ' in command
    assert command.endswith('sh "$installer")')


@pytest.mark.parametrize("address", [
    "https://h{a,b}", "https://host:", "https://host?", "http://h#",
    "https://host;touch", "https://host$(id)", "https://host..test",
])
def test_manual_commands_reject_ambiguous_origins(db, address):
    set_setting(db, SETTING_CONTROLLER_URL, address)
    db.flush()
    assert agent_releases.build_agent_manual_upgrade_command(db.get(models.Node, 1), TARGET, db) is None


def test_upgrade_snapshot_excludes_unrelated_runtime_fields(db, release):
    node = db.get(models.Node, 1)
    node.agent_platform = {**UPGRADE_PLATFORM, "network_interfaces": ["unrelated"]}
    db.commit()
    add_assets(release, "linux-x64-glibc2.31")
    task = queue(db)
    payload = task.payload
    assert payload["platform"] == "linux-x64-glibc2.31"
    assert payload["agent_platform"]["arch"] == "x64"
    assert "network_interfaces" not in payload["agent_platform"]
    assert payload["current_version"] == "0.7.0"
    assert "install_path" not in payload and "service_name" not in payload
    assert payload["force"] is False
    [claimed] = poll(db, platform={**UPGRADE_PLATFORM, "arch": "amd64", "kernel_version": "6.8"})
    assert claimed.id == task.id and claimed.payload == payload


@pytest.mark.parametrize("change", [
    "libc", "arch", "service", "glibc", "version", "same", "manifest", "asset",
    "hash", "size", "mode", "better-match", "controller", "scheduler", "force-type", "truncated",
])
def test_poll_never_dispatches_an_obsolete_upgrade_and_other_work_can_continue(db, release, change):
    task = queue(db)
    following = models.AgentTask(node_id=1, type="wireguard.status")
    db.add(following)
    changes = {}
    if change in {"libc", "arch", "service", "glibc", "scheduler"}:
        changes["platform"] = {
            **UPGRADE_PLATFORM,
            **{"libc": {"libc": "musl"}, "arch": {"arch": "arm64"}, "service": {"service_manager": "openrc"},
               "glibc": {"glibc": "2.28"}, "scheduler": {"has_systemd_run": False}}[change],
        }
    elif change in {"version", "same"}:
        changes["agent_version"] = "0.8.0" if change == "version" else TARGET
    elif change == "manifest":
        release.write_text("{")
    elif change == "asset":
        (release.parent / "asset").unlink()
    elif change == "truncated":
        (release.parent / "asset").write_bytes(b"partial")
    elif change == "better-match":
        add_assets(release, "linux-x64-glibc2.31")
    elif change == "controller":
        set_setting(db, SETTING_CONTROLLER_URL, "https://different.test")
    elif change == "force-type":
        task.payload = {**task.payload, "force": "false"}
    else:
        manifest = json.loads(release.read_text())
        asset = manifest["releases"][TARGET]["assets"]["linux-x64"]
        asset.update({"hash": {"sha256": "b" * 64}, "size": {"size": 5}, "mode": {"install_mode": "source"}}[change])
        release.write_text(json.dumps(manifest))
    db.commit()
    [next_task] = poll(db, **changes)
    assert next_task.id == following.id
    assert task.status == "failed" and task.started_at is None and task.finished_at is not None
    node = db.get(models.Node, 1)
    assert node.agent_update_status == "failed" and node.agent_last_error


@pytest.mark.parametrize("version", [TARGET, "0.8.0"])
def test_explicit_force_remains_valid_only_for_the_approved_current_version(db, release, version):
    db.get(models.Node, 1).agent_version = version
    db.commit()
    with pytest.raises(HTTPException) as error:
        queue(db)
    assert error.value.status_code == 409
    task = queue(db, force=True)
    assert task.payload["force"] is True
    assert not poll(db, agent_version="0.8.1")
    assert task.status == "failed"
    replacement = queue(db, force=True)
    [claimed] = poll(db)
    assert claimed.id == replacement.id and claimed.payload["target_version"] == TARGET
