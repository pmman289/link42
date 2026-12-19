"""BIRD 文件操作使用临时目录，不调用节点上的 bird 或 birdc。"""
from __future__ import annotations

import hashlib
import os
import stat
from unittest.mock import Mock

import pytest

from link42_agent.plugins import bird
from link42_api.node_plugins.bird import BirdNodePlugin


@pytest.fixture
def resources(tmp_path, monkeypatch):
    root = tmp_path / "etc" / "bird"
    root.mkdir(parents=True)
    files = [root / "bird.conf", root / "local.conf"]
    for i, path in enumerate(files):
        path.write_text(f"original {i}")
        path.chmod(0o640)
        os.utime(path, ns=(1_700_000_000_123_456_789,) * 2)
    monkeypatch.setattr(bird, "BIRD_ROOT", root)
    monkeypatch.setattr(bird, "BIRD_DEFAULT_MAIN", files[0])
    monkeypatch.setattr(bird, "BIRD_LEGACY_MAIN", root.parent / "bird.conf")
    monkeypatch.setattr(bird, "BIRD_BACKUP_DIR", tmp_path / "backups")
    monkeypatch.setattr(bird, "run_bird_config_check", Mock(return_value={"returncode": 0}))
    monkeypatch.setattr(bird, "run_bird_configure", Mock(return_value={"returncode": 0}))
    return files


def changes(resources):
    return [
        {"resource_key": str(file), "content": f"new {i}", "base_sha256": bird.file_sha256(file)}
        for i, file in enumerate(resources)
    ]


def test_read_hash_and_content_use_the_same_snapshot(monkeypatch, resources):
    reads = Mock(side_effect=[b"first", b"second"])
    monkeypatch.setattr(bird, "read_existing_bytes", reads)
    result = bird.read_bird_resource(str(resources[0]))
    assert result["sha256"] == hashlib.sha256(result["content"].encode()).hexdigest()
    assert result["size"] == len(result["content"])
    reads.assert_called_once()


def test_backup_failure_happens_before_any_active_file_changes(monkeypatch, resources):
    before = [p.stat().st_mtime_ns for p in resources]
    write = bird.atomic_write_bytes
    calls = 0

    def backup(*args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 2:
            assert resources[0].read_text() == "original 0"
            raise OSError("backup disk full")
        return write(*args, **kwargs)

    monkeypatch.setattr(bird, "atomic_write_bytes", backup)
    with pytest.raises(OSError, match="disk full"):
        bird.apply_bird_resources(changes(resources), reload=True, dry_run=False)
    assert [p.stat().st_mtime_ns for p in resources] == before
    bird.run_bird_config_check.assert_not_called()


def test_config_reload_failure_restores_metadata_and_leaves_open_readers_untouched(resources):
    bird.run_bird_configure.return_value = {"returncode": 1}
    before = [p.stat() for p in resources]
    with resources[0].open("rb") as original:
        def check():
            assert resources[0].read_text() == "new 0"
            assert original.read() == b"original 0"
            return {"returncode": 0}

        bird.run_bird_config_check.side_effect = check
        result = bird.apply_bird_resources(changes(resources), reload=True, dry_run=False)
    assert result["restored"] and not result["applied"]
    for i, path in enumerate(resources):
        assert path.read_text() == f"original {i}"
        assert path.stat().st_mtime_ns == before[i].st_mtime_ns
        assert stat.S_IMODE(path.stat().st_mode) == 0o640


def test_rollback_keeps_a_concurrent_edit_and_restores_other_files(resources):
    def check():
        resources[1].write_text("external edit")
        return {"returncode": 1}

    bird.run_bird_config_check.side_effect = check
    with pytest.raises(RuntimeError, match="local.conf"):
        bird.apply_bird_resources(changes(resources), reload=True, dry_run=False)
    assert resources[0].read_text() == "original 0"
    assert resources[1].read_text() == "external edit"
    bird.run_bird_configure.assert_not_called()


def test_single_apply_checks_current_version_before_publish(monkeypatch, resources):
    path = resources[0]
    old_hash = bird.file_sha256(path)
    write = bird.atomic_write_bytes

    def backup(*args, **kwargs):
        write(*args, **kwargs)
        path.write_text("external edit")

    monkeypatch.setattr(bird, "atomic_write_bytes", backup)
    with pytest.raises(ValueError, match="changed on node"):
        bird.apply_bird_resource(str(path), "new", old_hash, reload=True, dry_run=False)
    assert path.read_text() == "external edit"
    bird.run_bird_config_check.assert_not_called()


def test_validate_preserves_an_external_edit(resources):
    def check():
        resources[0].write_text("external edit")
        return {"returncode": 0}

    bird.run_bird_config_check.side_effect = check
    with pytest.raises((ValueError, RuntimeError), match="changed on node"):
        bird.validate_bird_resource(str(resources[0]), "proposed")
    assert resources[0].read_text() == "external edit"


def test_list_does_not_read_unrelated_legacy_symlink(resources, tmp_path):
    external = tmp_path / "unrelated"
    external.write_text("unrelated")
    bird.BIRD_LEGACY_MAIN.symlink_to(external)
    listing = bird.list_bird_resources()
    assert {f["resource_key"] for f in listing["files"]} == set(map(str, resources))


@pytest.mark.parametrize("action,payload", [
    ("read", {"resource_key": "/" + "a" * 500}),
    ("apply", {"resource_key": "/etc/bird/bird.conf", "content": "", "reload": "false"}),
    ("apply_many", {"files": [{"resource_key": "/etc/bird/bird.conf", "content": "a"}] * 2}),
])
def test_controller_rejects_ambiguous_bird_changes(action, payload):
    with pytest.raises(ValueError):
        BirdNodePlugin().validate_payload(action, payload, Mock())


def test_bird_tree_prefers_main_and_reports_skipped_files(resources):
    """单个不可读的大文件不会阻断整棵配置树。"""

    main, local = resources
    (main.parent / "a.conf").write_bytes(b"#" * (bird.BIRD_MAX_FILE_BYTES + 1))
    (main.parent / "b.conf").write_text("other")
    result = bird.list_bird_resources()
    assert result["partial"] is True
    assert [item["name"] for item in result["files"]] == [main.name, "b.conf", local.name]
