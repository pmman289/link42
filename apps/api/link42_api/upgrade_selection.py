"""按单节点规则预检。确认时、每批投递前均重读节点与发布清单。"""

from __future__ import annotations

from collections.abc import Collection
from typing import NamedTuple

from fastapi import HTTPException
from link42_common.version import AGENT_VERSION
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import models, schemas
from .agent_releases import (
    OFFLINE_REASON,
    agent_upgrade_platform,
    build_agent_upgrade_plan,
    controller_url_for_agent,
    load_agent_release_manifest,
    valid_release_version,
)
from .node_runtime import is_node_online
from .revisions import resource_revision
from .schemas.upgrade_batches import Eligibility, UpgradeCandidate, UpgradeChoice
from .system_settings import SETTING_CONTROLLER_URL, get_setting
from .upgrade_progress import WAITING_FOR_RESTART

Batch = models.AgentUpgradeBatch
Task = models.AgentTask
RESERVED_REASON = "该节点已加入批量升级，请在「节点列表 → 批量升级」查看进度"


class CheckedNode(NamedTuple):
    node: models.Node
    candidate: UpgradeCandidate
    plan: schemas.AgentUpgradePlan
    controller_url: str


def active_batch(db: Session, *, lock: bool = False) -> Batch | None:
    stmt = select(Batch).where(Batch.active_slot == 1)
    if lock:
        stmt = stmt.with_for_update().execution_options(populate_existing=True)
    return db.scalar(stmt)


def reserved_nodes(batch: Batch | None) -> set[int]:
    if batch is None:
        return set()
    return {
        row["node_id"] for row in batch.members
        if row["status"] in ("waiting", "queued", "running", "confirming")
    }


def check_single_upgrade(db: Session, node_id: int) -> None:
    if node_id in reserved_nodes(active_batch(db)):
        raise HTTPException(status_code=409, detail=RESERVED_REASON)


def node_identity(node: models.Node) -> str:
    """版本会随升级改变。此标记只约束原节点和原凭据，绝不随任务发往 Agent。"""
    return resource_revision("upgrade-identity", node.id, node.created_at, node.agent_token_hash)


def batch_claim_error(db: Session, node: models.Node, task: Task) -> str | None:
    batch = active_batch(db)
    if batch is None:
        return None
    for item in batch.members:
        if item["node_id"] == node.id and item["status"] in ("waiting", "queued", "running", "confirming"):
            if (batch.status == "stopping" or item["task_id"] != task.id
                    or item["upgrade_id"] != task.payload.get("upgrade_id")
                    or item["identity"] != node_identity(node)):
                return "节点身份或原批量升级任务已变化，请重新预检"
            break
    return None


def _classify(
    node: models.Node, plan: schemas.AgentUpgradePlan, reserved: set[int], busy: set[int],
) -> tuple[Eligibility, str]:
    if node.id in reserved:
        return "busy", "已在批量升级中"
    if node.id in busy or node.agent_update_status in WAITING_FOR_RESTART:
        return "busy", "已有未完成的节点任务或正在等待重启确认"
    if not node.agent_version:
        return "unavailable", "等待 Agent 首次上报版本"
    if not valid_release_version(node.agent_version):
        return "unavailable", "无法确认 Agent 版本，请在节点上核对"
    if plan.upgrade_mode == "none":
        return "current", "已是目标版本或更高版本"
    if plan.upgrade_mode == "self_upgrade":
        return "ready", "支持主控下发"
    if plan.upgrade_mode == "manual" and plan.manual_command:
        if plan.reason == OFFLINE_REASON:
            return "offline", "Agent 心跳超时，恢复后请重新预检"
        if agent_upgrade_platform(node)["service_manager"] not in {"openrc", "systemd", "openwrt-uci"}:
            return "unavailable", "无法确认服务管理方式，请在节点上核对安装环境"
        return "manual", plan.reason or "需要使用安装器覆盖升级"
    return "unavailable", plan.reason or "缺少匹配的升级资源"


def inspect_nodes(
    db: Session, *, ids: Collection[int] | None = None, reserved: set[int] | None = None,
    lock: bool = False,
) -> tuple[str, dict[int, CheckedNode]]:
    catalog = load_agent_release_manifest()
    version = catalog.get("latest") or AGENT_VERSION
    release = catalog.get("releases", {}).get(version)
    # 任何版本或平台资源发生变化，都须重新确认。只向浏览器公开不透明的版本标记。
    release_revision = resource_revision("agent-release", version, release)
    stmt = select(models.Node).order_by(models.Node.id)
    work = select(Task.node_id).where(Task.status.in_(("pending", "running")), Task.queue != "query")
    if ids is not None:
        stmt = stmt.where(models.Node.id.in_(ids))
        work = work.where(Task.node_id.in_(ids))
    if lock:
        stmt = stmt.with_for_update().execution_options(populate_existing=True)
    nodes = list(db.scalars(stmt))
    busy = set(db.scalars(work))
    default_url = get_setting(db, SETTING_CONTROLLER_URL) or ""
    output: dict[int, CheckedNode] = {}
    for node in nodes:
        url = controller_url_for_agent(db, node, default_url=default_url)
        plan = build_agent_upgrade_plan(node, db, manifest=catalog, default_url=default_url)
        mode, reason = _classify(node, plan, reserved or set(), busy)
        platform = agent_upgrade_platform(node)
        revision = resource_revision(
            "agent-batch", node.id, node.created_at, node.agent_token_hash, node.name, node.agent_version,
            node.agent_protocol_version, platform, url, mode, release_revision,
            plan.matched_platform,
        )
        candidate = UpgradeCandidate(
            node_id=node.id, revision=revision, name=node.name, region=node.region,
            current_version=node.agent_version, service=platform["service_manager"] or "未知",
            mode=mode, reason=reason, online=is_node_online(node),
        )
        output[node.id] = CheckedNode(node, candidate, plan, url)
    return version, output


def verify_selection(
    db: Session, requested: list[UpgradeChoice], target: str, expected: Eligibility,
) -> list[CheckedNode]:
    """拒绝过期的整份选择，不能静默改成另一版本或只下发其中几台。"""
    version, checked = inspect_nodes(
        db, ids=[item.node_id for item in requested], reserved=reserved_nodes(active_batch(db)), lock=True,
    )
    if version != target:
        raise HTTPException(status_code=409, detail="发布版本已变化，请刷新预检")
    for item in requested:
        current = checked.get(item.node_id)
        if not current:
            raise HTTPException(status_code=409, detail="节点已移除，请刷新预检")
        candidate = current.candidate
        if candidate.mode != expected or candidate.revision != item.revision:
            raise HTTPException(status_code=409, detail=f"节点 #{item.node_id} 的升级条件已变化，请刷新预检")
    return [checked[item.node_id] for item in requested]
