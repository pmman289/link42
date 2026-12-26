"""节点 Agent 升级计划和排队。"""

from __future__ import annotations

import logging
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException
from link42_common.time import utc_now
from sqlalchemy.orm import Session

from .. import models, schemas
from ..agent_releases import (
    agent_release_download_url,
    agent_upgrade_platform,
    build_agent_upgrade_plan,
    controller_url_for_agent,
)
from ..database import get_db
from ..node_runtime import parse_version, require_task_supported
from ..node_tasks import enqueue_node_task, lock_node
from ..revisions import RevisionHeader, check_revision, node_revision
from ..schemas.validation import PathId
from ..task_lifecycle import fail_active_task
from ..task_summary import summarize_agent_task
from ..upgrade_progress import WAITING_FOR_RESTART, observe_upgrade

router = APIRouter(tags=["Agent 升级"])
logger = logging.getLogger(__name__)


@router.get("/api/nodes/{node_id}/agent/upgrade-plan", response_model=schemas.AgentUpgradePlan)
def get_agent_upgrade_plan(
    node_id: PathId,
    target_version: str | None = None,
    force: bool = False,
    db: Session = Depends(get_db),
) -> schemas.AgentUpgradePlan:
    """为节点生成 Agent 升级计划。"""

    node = db.get(models.Node, node_id)
    if node is None:
        raise HTTPException(status_code=404, detail="node not found")
    return build_agent_upgrade_plan(node, db, target_version=target_version, force=force)


@router.post("/api/nodes/{node_id}/agent/upgrade", response_model=schemas.TaskRequestResult)
def request_agent_upgrade(
    node_id: PathId,
    payload: schemas.AgentUpgradeRequest,
    db: Session = Depends(get_db),
    revision: RevisionHeader = None,
) -> schemas.TaskRequestResult:
    """创建 Agent 自升级任务。"""

    node = lock_node(db, node_id)
    if revision is not None:
        check_revision(revision, node_revision(node))
    observe_upgrade(db, node)
    if node.agent_update_status in WAITING_FOR_RESTART:
        raise HTTPException(status_code=409, detail="agent upgrade is awaiting restart confirmation")
    plan = build_agent_upgrade_plan(node, db, target_version=payload.target_version, force=payload.force)
    if plan.upgrade_mode != "self_upgrade" or not plan.target_version or not plan.matched_platform or not plan.matched_asset:
        raise HTTPException(status_code=409, detail=plan.reason or "agent self upgrade is not available")
    require_task_supported(node, "agent.self_upgrade")
    controller_url = controller_url_for_agent(db, node)
    if not controller_url:
        raise HTTPException(status_code=400, detail="controller url is required before agent upgrade")
    asset = plan.matched_asset
    requested = models.AgentTask(
        node_id=node_id,
        type="agent.self_upgrade",
        dedup_key=f"node:{node_id}:agent.self_upgrade",
        payload={
            "upgrade_id": uuid4().hex,
            "current_version": node.agent_version,
            "target_version": plan.target_version,
            "force": payload.force,
            "agent_platform": agent_upgrade_platform(node),
            "platform": plan.matched_platform,
            "download_url": agent_release_download_url(controller_url, plan.target_version, plan.matched_platform),
            "sha256": asset.sha256,
            "size": asset.size,
            "upgrade_mode": asset.install_mode,
            "binary_args": ["--version"],
            # 仅保留旧协议的兼容字段。新版由节点核实服务和程序路径。
            **({"install_path": "/usr/local/bin/link42-agent"} if parse_version(node.agent_version) < (0, 7, 0) else {}),
            "rollback": True,
        },
    )
    task, created = enqueue_node_task(db, requested)
    if not created and task.payload.get("download_url") != requested.payload["download_url"]:
        # 同版本重试时不能复用仍指向旧主控的任务。已被领取的任务必须等它结束。
        if task.status != "pending" or not fail_active_task(
            db, task, utc_now(), {"error": "升级下载地址已变化，已替换未领取的升级任务"},
            expected_status="pending",
        ):
            raise HTTPException(status_code=409, detail="旧升级任务已在执行，请等待结束后重试")
        task, created = enqueue_node_task(db, requested)
    if not created:
        response = schemas.TaskRequestResult(task_id=task.id, status=task.status, message="升级任务已存在")
        db.commit()
        return response
    node.agent_update_status = "queued"
    node.agent_last_error = None
    db.commit()
    db.refresh(task)
    logger.info(
        "创建 Agent 升级任务 node_id=%s target_version=%s platform=%s task=%s",
        node_id,
        plan.target_version,
        plan.matched_platform,
        summarize_agent_task(task),
    )
    return schemas.TaskRequestResult(task_id=task.id, status=task.status, message="升级任务已创建")
