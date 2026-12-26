"""WireGuard 单端操作权限和部署计划的确认条件。"""

from __future__ import annotations

from typing import Any

from fastapi import HTTPException
from link42_common.connection_types import WIREGUARD_TASKS
from link42_wireguard import parse_wg_quick
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from . import models
from .import_candidates import require_current_import
from .interface_lifecycle import ensure_unique_interface_name
from .schemas.validation import MAX_DATABASE_ID, _validate_linux_interface_name
from .wireguard_service import count_enabled_peers, deployment_preview


def require_individual_config(interface: models.WireGuardInterface) -> None:
    """只有手动配置和已接管的导入配置可以单端改动。"""

    if interface.source == "managed-node":
        raise HTTPException(status_code=400, detail="use managed link operation")
    if interface.source == "imported" and not interface.managed:
        raise HTTPException(status_code=409, detail="take over imported config before modifying it")


def require_single_peer_import(interface: models.WireGuardInterface) -> None:
    """导入只保存第一个对端，接管和双端替换都必须检查原始文件。"""

    warnings = interface.warnings if isinstance(interface.warnings, list) else []
    if any("多个 Peer" in str(warning) for warning in warnings) or (
        interface.deployed_config and len(parse_wg_quick(interface.deployed_config).peers) > 1
    ):
        raise HTTPException(
            status_code=400,
            detail="imported config contains multiple peers and must be split before takeover",
        )


def deployment_task(plan: models.ChangePlan) -> tuple[str, dict[str, Any], int | None]:
    """草稿是待确认的 WireGuard 配置快照，不能作为任意 Agent 动作的入口。"""

    envelope = plan.payload if isinstance(plan.payload, dict) else {}
    payload = envelope.get("task_payload")
    kind = envelope.get("task_type")
    if not isinstance(payload, dict) or kind != WIREGUARD_TASKS.apply_config:
        raise HTTPException(status_code=400, detail="change plan has invalid deployment task")
    node_id = payload.get("node_id")
    if type(node_id) is not int or not 1 <= node_id <= MAX_DATABASE_ID:
        raise HTTPException(status_code=400, detail="change plan task payload has invalid node id")
    if plan.affected_node_ids and (
        plan.affected_node_ids != [node_id] or type(plan.affected_node_ids[0]) is not int
    ):
        raise HTTPException(status_code=409, detail="change plan target node has changed")
    post = envelope.get("post_confirm", {})
    if not isinstance(post, dict) or post.keys() - {"set_interface_managed"}:
        raise HTTPException(status_code=400, detail="change plan has invalid post-confirm action")
    takeover = post.get("set_interface_managed")
    if takeover is not None and (type(takeover) is not int or not 1 <= takeover <= MAX_DATABASE_ID):
        raise HTTPException(status_code=400, detail="change plan has invalid takeover target")
    return kind, payload, takeover


def _validate_legacy_deployment(db: Session, payload: dict[str, Any]) -> None:
    """无实例编号的早期计划仅能部署新文件，不能接管、清理或覆盖已登记的同名接口。"""

    name, config = payload.get("interface_name"), payload.get("config")
    if (not isinstance(name, str) or not isinstance(config, str) or not config.strip()
            or payload.keys() - {"node_id", "interface_name", "config", "managed", "import_path"}):
        raise HTTPException(status_code=400, detail="invalid legacy WireGuard deployment")
    try:
        if _validate_linux_interface_name(name) != name:
            raise ValueError("interface name contains whitespace")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="invalid legacy WireGuard interface name") from exc
    ensure_unique_interface_name(db, payload["node_id"], name)


def validate_deployment_snapshot(
    db: Session,
    plan: models.ChangePlan,
    task_type: str,
    task_payload: dict[str, Any],
    takeover_id: int | None,
) -> models.WireGuardInterface | None:
    """认领草稿后重新读取目标，防止另一标签页的编辑或部署使预览失效。"""

    if "interface_id" not in task_payload:
        # 早期版本存在只带节点和接口名的任务，不允许用它改变配置归属。
        if takeover_id is not None:
            raise HTTPException(status_code=400, detail="change plan task payload has invalid interface id")
        _validate_legacy_deployment(db, task_payload)
        return None
    interface_id = task_payload["interface_id"]
    if type(interface_id) is not int or not 1 <= interface_id <= MAX_DATABASE_ID:
        raise HTTPException(status_code=400, detail="change plan task payload has invalid interface id")
    interface = db.scalar(
        select(models.WireGuardInterface)
        .options(selectinload(models.WireGuardInterface.peers))
        .where(models.WireGuardInterface.id == interface_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    stale = HTTPException(status_code=409, detail="change plan interface has changed or been deleted; generate a new plan")
    if (
        interface is None
        or task_type != WIREGUARD_TASKS.apply_config
        or interface.node_id != task_payload["node_id"]
        or interface.name != task_payload.get("interface_name")
        or count_enabled_peers(interface) != 1
    ):
        raise stale

    takeover = takeover_id is not None
    if takeover:
        if (
            type(takeover_id) is not int or takeover_id != interface.id
            or interface.source != "imported" or interface.managed or interface.deployed_config
        ):
            raise stale
        require_single_peer_import(interface)
        require_current_import(db, interface)
    else:
        require_individual_config(interface)

    expected, diff = deployment_preview(interface, takeover=takeover)
    if "config_identity" not in task_payload:
        # 历史草稿缺少实例标识，仍须逐项核对配置文本、旧接口名和差异。
        expected.pop("config_identity")
    if expected != task_payload or diff != plan.diff:
        raise stale
    return interface
