"""主控生成真实任务，交由同版本 Agent 处理。系统管理器只读写测试替身。"""

import pytest
from sqlalchemy import select

from link42_agent.config import AgentConfig
from link42_agent.task_handlers import execute_registered_task
from link42_api import models, schemas
from link42_api.routes import managed_links
from link42_common.connection_types import WIREGUARD_TASKS as WG
from test_connection_ownership import report, setup_nodes, take, tasks
from test_managed_link_lifecycle import create, db as db, options
from test_wireguard_recovery import host as host
from test_wireguard_uci_ownership import uci as uci


def _run(db, task, root):
    config = AgentConfig("http://panel", 1, "fixture", wireguard_dir=str(root))
    result = execute_registered_task(task.type, task.payload, config)
    report(db, task, **result)
    assert db.get(models.AgentTask, task.id).status == "succeeded"
    return result


def _exercise(db, root, backend):
    setup_nodes(db, backend)
    left, _ = create(db)
    first = take(db, WG.apply_config)
    assert first.payload["requires_uci_backend"] is (backend == "uci")
    _run(db, first, root)
    target = db.get(models.WireGuardInterface, left)
    assert target.deployed_config == first.payload["config"] and target.extras["node_config_owned"] is True
    # 第二端仍在排队，停止时先取消再恢复。
    managed_links.stop_managed_link(left, db)
    _run(db, take(db, WG.stop), root)
    assert target.runtime_status == "stopped"
    managed_links.start_managed_link(left, db)
    _run(db, take(db, WG.start), root)
    assert target.runtime_status == "running"
    values = {**options(), "local_interface_name": "next1", "mtu": 1370}
    managed_links.update_managed_link(left, schemas.ManagedLinkUpdate(**values), db)
    renamed = take(db, WG.apply_config)
    assert renamed.payload["rename_with_rollback"] is True
    assert _run(db, renamed, root)["rename_cleanup"]["confirmed"] is True
    assert not target.extras.get("previous_interface_name") and target.deployed_config == renamed.payload["config"]
    managed_links.stop_managed_link(left, db)
    _run(db, take(db, WG.stop), root)
    managed_links.delete_managed_link(left, db, delete_node_config=True)
    _run(db, take(db, WG.delete_config), root)
    assert db.scalar(select(models.ConnectionCleanup)) is None


def test_uci_apply_restart_rename_and_delete(db, uci):
    _exercise(db, uci.root / "wg", "uci")
    assert not uci.active and set(uci.sections) == {"lan"}


def test_file_apply_restart_rename_and_delete(db, host):
    _exercise(db, host.root, "file")
    assert not host.running and not host.enabled
    assert [p.name for p in host.root.glob("*.conf")] == ["wg0.conf"]
    assert (host.root / "wg0.conf").read_text() == "saved"


def test_uci_first_deployment_and_stop_never_touch_an_external_wg_section(db, uci):
    setup_nodes(db, "uci")
    left, _ = create(db)
    task = take(db, WG.apply_config)
    managed_links.stop_managed_link(left, db)
    uci.sections.update({
        "wg1": {"": "interface", "proto": "wireguard"},
        "manual": {"": "wireguard_wg1", "public_key": "external"},
    })
    uci.active.add("wg1")
    uci.persist()
    original = uci.path.read_bytes()
    config = AgentConfig("http://panel", 1, "fixture", wireguard_dir=str(uci.root / "wg"))
    with pytest.raises(RuntimeError, match="already exists"):
        execute_registered_task(task.type, task.payload, config)
    report(db, task, False, error="already exists")
    assert not tasks(db)
    assert not uci.mutations() and original == uci.path.read_bytes() and uci.active == {"wg1"}
