"""导出只验证内容和来源，不执行剧本或安装器。"""

import hashlib
import json

import pytest
from fastapi import HTTPException
from sqlalchemy import select

from control_fixtures import UPGRADE_PLATFORM, prepare_upgrade_release
from control_fixtures import db as db
from link42_api import models
from link42_api.config import settings
from link42_api.routes import upgrade_batches as routes
from link42_api.schemas.upgrade_batches import UpgradeChoice, UpgradeSelection
from link42_common.time import utc_now

TARGET = "0.7.0"
INSTALLER = b"test fixture only; not an installer"


@pytest.fixture
def legacy(db, tmp_path, monkeypatch):
    prepare_upgrade_release(db, tmp_path, monkeypatch, TARGET)
    root = tmp_path / "deploy/sh"
    root.mkdir(parents=True)
    (root / "link42-agent.sh").write_bytes(INSTALLER)
    monkeypatch.setattr(settings, "install_asset_dir", str(tmp_path))
    manifest = tmp_path / "test-releases/manifest.json"
    catalog = json.loads(manifest.read_text())
    release = catalog["releases"][TARGET]["assets"]
    release["openwrt-source"] = {**release["linux-x64"], "install_mode": "source"}
    manifest.write_text(json.dumps(catalog))
    for manager, version in (("openwrt-uci", "0.6.28"), ("openrc", "0.5.8"), ("systemd", "0.7.0")):
        db.add(models.Node(
            name=f"node-{manager}{{{{ untrusted }}}}", status="online", last_seen_at=utc_now(),
            agent_token_hash="sensitive-hash", agent_version=version,
            agent_platform={**UPGRADE_PLATFORM, "service_manager": manager,
                            "libc": "glibc" if manager == "systemd" else "musl"},
            agent_controller_url="https://edge.example:8443",
        ))
    db.commit()
    plan = routes.upgrade_overview(db)
    assert [node.mode for node in plan.nodes] == ["manual"] * 3 + ["current"]
    return UpgradeSelection(
        target_version=TARGET,
        nodes=[UpgradeChoice(node_id=n.node_id, revision=n.revision) for n in plan.nodes[:3]],
    )


def test_migration_uses_per_node_origin_and_pinned_installer_with_no_secrets(db, legacy):
    files = routes.export_upgrade_migration(legacy, db)
    assert files.filename == "link42-migration-0.7.0.json"
    play, = json.loads(files.content)
    assert play["hosts"] == "link42_agents" and play["serial"] == 1 and play["any_errors_fatal"] is True
    targets = play["vars"]["link42_targets"]
    assert targets == {
        "node_1": {"origin": "http://controller.test", "id": 1, "version": "0.6.34"},
        "node_2": {"origin": "https://edge.example:8443", "id": 2, "version": "0.6.28"},
        "node_3": {"origin": "https://edge.example:8443", "id": 3, "version": "0.5.8"},
    }
    assert files.inventory.startswith("[link42_agents]\n")
    assert "link42_node_id=3" in files.inventory and "node_4" not in files.inventory
    assert files.inventory.count(".invalid") == 3
    for sensitive in [
        "sensitive-hash", "untrusted", "LINK42_AGENT_TOKEN", "192.0.2.1", "ansible_password",
        db.get(models.Node, 1).agent_token_hash, legacy.nodes[0].revision, "ansible.builtin.shell",
    ]:
        assert sensitive not in files.content + files.inventory
    assert all(item in files.content for item in [
        "LINK42_SERVER_URL=", "LINK42_NODE_ID=", "link42_service_name", "link42_env_dir", "link42_agent_bin",
        hashlib.sha256(INSTALLER).hexdigest(),
    ])
    block = play["tasks"][-1]
    assert block["when"] == "not ansible_check_mode"
    fetch = block["block"][1]["ansible.builtin.uri"]
    assert fetch["follow_redirects"] == "none" and fetch["validate_certs"] is True and fetch["status_code"] == 200
    assert block["block"][4]["environment"]["LINK42_AGENT_VERSION"] == TARGET
    assert block["always"][0]["ansible.builtin.file"]["state"] == "absent"
    assert not db.scalar(select(models.AgentTask.id))
    assert not db.scalar(select(models.AgentUpgradeBatch.id))


@pytest.mark.parametrize("change", ["origin", "hash", "current", "version", "resource"])
def test_migration_rechecks_legacy_snapshot(db, legacy, change, tmp_path):
    first = db.get(models.Node, 1)
    if change == "origin":
        first.agent_controller_url = "https://new.example"
    elif change == "hash":
        first.agent_token_hash = "another"
    elif change == "current":
        first.agent_version = TARGET
    elif change == "resource":
        (tmp_path / "test-releases/asset").unlink()
    else:
        legacy.target_version = "0.7.2"
    db.commit()
    with pytest.raises(HTTPException) as stale:
        routes.export_upgrade_migration(legacy, db)
    assert stale.value.status_code == 409
    assert not db.scalar(select(models.AgentTask.id))


def test_missing_or_linked_installer_blocks_export(db, legacy, tmp_path):
    installer = tmp_path / "deploy/sh/link42-agent.sh"
    installer.unlink()
    with pytest.raises(HTTPException):
        routes.export_upgrade_migration(legacy, db)
    installer.symlink_to(tmp_path / "test-releases/asset")
    with pytest.raises(HTTPException):
        routes.export_upgrade_migration(legacy, db)
