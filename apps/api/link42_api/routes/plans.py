"""手动部署差异预览、草稿确认与执行状态。"""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, HTTPException
from link42_common.time import utc_now
from sqlalchemy import select, update
from sqlalchemy.orm import Session, selectinload

from .. import models, schemas
from ..connection_drivers import connection_driver_for_interface
from ..database import ensure_sqlite_transaction, get_db
from ..database_results import affected_rows
from ..interface_lifecycle import require_not_stopping
from ..node_runtime import require_online_node, require_task_supported
from ..revisions import RevisionHeader, check_revision, wireguard_revision
from ..schemas.validation import PathId
from ..task_lifecycle import expire_task_if_overdue
from ..task_summary import summarize_agent_task
from ..wireguard_plans import deployment_task, require_individual_config, validate_deployment_snapshot
from ..wireguard_service import count_enabled_peers, deployment_preview
from ..wireguard_tasks import create_change_plan_agent_tasks, has_active_interface_task

router = APIRouter(tags=["部署计划"])
logger = logging.getLogger(__name__)


@router.post("/api/wireguard/interfaces/{interface_id}/plan-apply", response_model=schemas.ChangePlanRead)
@router.post("/api/wireguard/configs/{interface_id}/plan-apply", response_model=schemas.ChangePlanRead)
def plan_apply(
    interface_id: PathId, db: Session = Depends(get_db), revision: RevisionHeader = None,
) -> models.ChangePlan:
    """为 WireGuard 配置生成部署计划，但不立即下发到 Agent。"""
    ensure_sqlite_transaction(db, immediate=True)
    interface = db.scalar(
        select(models.WireGuardInterface)
        .execution_options(populate_existing=True)
        .options(selectinload(models.WireGuardInterface.peers))
        .where(models.WireGuardInterface.id == interface_id)
    )
    if interface is None:
        raise HTTPException(status_code=404, detail="interface not found")
    if revision is not None:
        check_revision(revision, wireguard_revision(interface))
    require_online_node(db, interface.node_id)
    if interface.source == "managed-node":
        raise HTTPException(status_code=400, detail="managed node links are deployed directly")
    require_individual_config(interface)
    enabled_peer_count = count_enabled_peers(interface)
    if enabled_peer_count != 1:
        raise HTTPException(
            status_code=400,
            detail="deployable wireguard config must have exactly one enabled peer",
        )

    task_payload, diff = deployment_preview(interface)
    driver = connection_driver_for_interface(interface)
    plan = models.ChangePlan(
        title=f"Apply WireGuard interface {interface.name}",
        summary=f"Deploy WireGuard config for node {interface.node_id} interface {interface.name}",
        affected_node_ids=[interface.node_id],
        diff=diff,
        payload={"task_type": driver.tasks.apply_config, "task_payload": task_payload},
    )
    db.add(plan)
    db.commit()
    db.refresh(plan)
    logger.info(
        "生成部署计划 plan_id=%s node_id=%s interface_id=%s interface_name=%s diff_lines=%d",
        plan.id,
        interface.node_id,
        interface.id,
        interface.name,
        len(diff.splitlines()),
    )
    return plan


@router.post("/api/change-plans/{plan_id}/confirm", response_model=schemas.ChangePlanRead)
def confirm_change_plan(plan_id: PathId, db: Session = Depends(get_db)) -> models.ChangePlan:
    """确认部署计划，并创建等待 Agent 拉取的任务。"""
    ensure_sqlite_transaction(db, immediate=True)
    plan = db.get(models.ChangePlan, plan_id, with_for_update=True, populate_existing=True)
    if plan is None:
        raise HTTPException(status_code=404, detail="change plan not found")
    if plan.status != "draft":
        raise HTTPException(status_code=409, detail="change plan is not draft")
    if not isinstance(plan.diff, str) or not plan.diff.strip():
        raise HTTPException(status_code=400, detail="change plan has no diff")

    task_type, task_payload, takeover_id = deployment_task(plan)
    node = require_online_node(db, task_payload["node_id"])
    require_task_supported(node, task_type)

    confirmed_at = utc_now()
    claimed_plan = db.execute(
        update(models.ChangePlan)
        .where(models.ChangePlan.id == plan.id, models.ChangePlan.status == "draft")
        .values(status="confirmed", confirmed_at=confirmed_at)
        .execution_options(synchronize_session="fetch")
    )
    if affected_rows(claimed_plan) != 1:
        db.refresh(plan)
        raise HTTPException(status_code=409, detail="change plan is no longer draft")
    try:
        interface = validate_deployment_snapshot(db, plan, task_type, task_payload, takeover_id)
        if interface is not None:
            require_not_stopping(db, interface)
            if has_active_interface_task(db, interface.id, task_type):
                raise HTTPException(status_code=409, detail="a deployment is already active for this interface")
            if takeover_id is not None:
                # 校验目标后再改变归属，失败时与计划认领一起回滚。
                interface.managed = True
        created_tasks = create_change_plan_agent_tasks(db, plan, task_type, task_payload)
        db.flush()
    except HTTPException:
        db.rollback()
        raise
    logger.info(
        "确认部署计划 plan_id=%s node_id=%s task_type=%s tasks=%s",
        plan.id,
        task_payload["node_id"],
        task_type,
        [summarize_agent_task(task) for task in created_tasks],
    )
    db.commit()
    db.refresh(plan)
    return plan


@router.get("/api/change-plans/{plan_id}", response_model=schemas.ChangePlanRead)
def get_change_plan(plan_id: PathId, db: Session = Depends(get_db)) -> models.ChangePlan:
    """读取部署计划状态，供前端确认 Agent 是否执行完成。"""

    plan = db.get(models.ChangePlan, plan_id)
    if plan is None:
        raise HTTPException(status_code=404, detail="change plan not found")
    if plan.status == "confirmed":
        now = utc_now()
        expired = sum(expire_task_if_overdue(db, task, now) for task in plan.tasks)
        if expired:
            db.commit()
            db.refresh(plan)
    return plan
