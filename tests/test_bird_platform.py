"""仅调用 Agent 的插件入口。所有路径和配置检查都使用隔离替身。"""

from __future__ import annotations

from pathlib import Path
import stat
from unittest.mock import Mock

import pytest

from link42_agent.config import AgentConfig
from link42_agent.plugins import bird
from link42_agent.plugins.base import AgentPluginContext


@pytest.fixture
def node(tmp_path, monkeypatch):
    root = tmp_path / "etc" / "bird"
    root.mkdir(parents=True)
    main = root / "bird.conf"
    main.write_bytes(b"before\n")
    monkeypatch.setattr(bird, "BIRD_ROOT", root)
    monkeypatch.setattr(bird, "BIRD_DEFAULT_MAIN", main)
    monkeypatch.setattr(bird, "BIRD_LEGACY_MAIN", root.parent / "bird.conf")
    monkeypatch.setattr(bird, "BIRD_BACKUP_DIR", tmp_path / "var/lib/link42/backups/bird")
    monkeypatch.setattr(bird, "BIRD_OPENWRT_BACKUP_DIR", tmp_path / "etc/link42/backups/bird")
    monkeypatch.setattr(bird, "run_command", lambda *_a, **_kw: pytest.fail("unexpected command"))
    monkeypatch.setattr(bird, "run_bird_config_check", Mock(return_value={"returncode": 0}))
    monkeypatch.setattr(bird, "run_bird_configure", Mock(return_value={"returncode": 0}))
    return AgentPluginContext(AgentConfig("https://controller.invalid", 1, "test"), platform={})


def payload(action, **options):
    change = {"resource_key": str(bird.BIRD_DEFAULT_MAIN), "content": "after\n"}
    if action == "apply_many":
        return {"files": [change], **options}
    return {**change, **options}


@pytest.mark.parametrize("action", ["validate", "apply"])
@pytest.mark.parametrize("fields", [{}, {"content": None}, {"content": 0}, {"content": False}, {"content": []}])
def test_missing_or_non_text_content_cannot_erase_file(node, action, fields):
    change = {"resource_key": str(bird.BIRD_DEFAULT_MAIN), **fields}
    with pytest.raises(ValueError, match="content must be a string"):
        bird.BirdAgentPlugin().execute(action, change, node)
    assert bird.BIRD_DEFAULT_MAIN.read_bytes() == b"before\n"
    assert not bird.BIRD_BACKUP_DIR.exists()
    bird.run_bird_config_check.assert_not_called()
    bird.run_bird_configure.assert_not_called()


@pytest.mark.parametrize("action", ["apply", "apply_many"])
@pytest.mark.parametrize("value", ["false", "true", None, 0, 1, {}])
def test_reload_requires_a_real_boolean_before_mutation(node, action, value):
    with pytest.raises(ValueError, match="reload must be a boolean"):
        bird.BirdAgentPlugin().execute(action, payload(action, reload=value), node)
    assert bird.BIRD_DEFAULT_MAIN.read_bytes() == b"before\n"
    assert not bird.BIRD_BACKUP_DIR.exists()
    bird.run_bird_config_check.assert_not_called()
    bird.run_bird_configure.assert_not_called()


@pytest.mark.parametrize("action", ["apply", "apply_many"])
@pytest.mark.parametrize("platform", [{"is_openwrt": True}, {"is_openwrt": False, "distro_id": "openwrt"}])
def test_openwrt_uses_private_persistent_backup_even_with_symlinked_var(tmp_path, node, action, platform):
    volatile = tmp_path / "tmp"
    volatile.mkdir()
    (tmp_path / "var").symlink_to(volatile, target_is_directory=True)
    node.platform = platform
    result = bird.BirdAgentPlugin().execute(action, payload(action, reload=False), node)
    backup = Path((result if action == "apply" else result["files"][0])["backup_ref"])
    assert backup.parent == bird.BIRD_OPENWRT_BACKUP_DIR
    assert stat.S_IMODE(backup.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(backup.stat().st_mode) == 0o600
    assert backup.read_bytes() == b"before\n"
    assert list(volatile.iterdir()) == []
    assert result["applied"] and bird.BIRD_DEFAULT_MAIN.read_bytes() == b"after\n"
    bird.run_bird_configure.assert_not_called()


@pytest.mark.parametrize("openwrt", [True, False])
def test_neither_backup_tree_accepts_redirected_paths_or_payload_overrides(node, tmp_path, openwrt):
    node.platform = {"is_openwrt": openwrt}
    outside = tmp_path / "outside"
    outside.mkdir()
    root = bird.BIRD_OPENWRT_BACKUP_DIR if openwrt else bird.BIRD_BACKUP_DIR
    root.parent.mkdir(parents=True)
    root.symlink_to(outside, target_is_directory=True)
    with pytest.raises(ValueError, match="symbolic links"):
        bird.BirdAgentPlugin().execute(
            "apply", payload("apply", is_openwrt=not openwrt, backup_dir=str(outside)), node,
        )
    assert list(outside.iterdir()) == []
    assert bird.BIRD_DEFAULT_MAIN.read_bytes() == b"before\n"


def test_explicit_empty_text_and_default_reload_are_supported(node):
    result = bird.BirdAgentPlugin().execute("apply", payload("apply", content=""), node)
    assert result["applied"] and bird.BIRD_DEFAULT_MAIN.read_bytes() == b""
    assert Path(result["backup_ref"]).parent == bird.BIRD_BACKUP_DIR
    bird.run_bird_configure.assert_called_once_with()
