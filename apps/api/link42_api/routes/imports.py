"""扫描配置、观察导入与接管计划。"""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, HTTPException
from link42_common.connection_types import WIREGUARD_TASKS
from link42_common.time import utc_now
from sqlalchemy import select, update
from sqlalchemy.orm import Session, load_only, selectinload

from .. import models, schemas
from ..connection_drivers import connection_driver_for_interface
from ..database import ensure_sqlite_transaction, get_db
from ..database_results import affected_rows
from ..import_candidates import (
    existing_interface_names,
    imported_extras,
    normalize_import_candidate_parsed,
)
from ..interface_lifecycle import ensure_unique_interface_name
from ..node_runtime import (
    node_uses_openwrt_uci,
    require_online_node,
    require_task_supported,
)
from ..node_tasks import enqueue_node_task
from ..schemas.validation import PathId
from ..task_summary import summarize_agent_task
from ..wireguard_configs import imported_secret_ref
from ..wireguard_plans import require_single_peer_import
from ..wireguard_service import count_enabled_peers, deployment_preview, split_endpoint
from ..write_conflicts import flush_unique_or_conflict

router = APIRouter(tags=["配置导入"])
logger = logging.getLogger(__name__)


@router.post("/api/nodes/{node_id}/wireguard/import-scan", response_model=schemas.TaskRequestResult)
def request_import_scan(node_id: PathId, db: Session = Depends(get_db)) -> schemas.TaskRequestResult:
    """直接创建扫描现有 wg-quick 配置的 Agent 任务。"""

    node = require_online_node(db, node_id, writing=True)
    if node_uses_openwrt_uci(node):
        raise HTTPException(status_code=409, detail="OpenWrt UCI nodes do not support wg-quick import scan")
    task_type = WIREGUARD_TASKS.import_scan
    if task_type is None:
        raise HTTPException(status_code=409, detail="import scan is unavailable")
    require_task_supported(node, task_type)
    task = models.AgentTask(
        node_id=node_id,
        type=task_type,
        dedup_key=f"node:{node_id}:{task_type}",
        payload={"node_id": node_id},
    )
    task, created = enqueue_node_task(db, task)
    result = schemas.TaskRequestResult(
        task_id=task.id, status=task.status, message="scan task queued" if created else "scan task already queued",
    )
    logger.info("导入扫描任务 node_id=%s created=%s task=%s", node_id, created, summarize_agent_task(task))
    db.commit()
    return result


@router.get("/api/nodes/{node_id}/wireguard/import-candidates", response_model=list[schemas.ImportCandidateRead])
def list_import_candidates(node_id: PathId, db: Session = Depends(get_db)) -> list[models.ImportCandidate]:
    """列出 Agent 扫描回来的 wg-quick 导入候选。"""
    if db.get(models.Node, node_id) is None:
        raise HTTPException(status_code=404, detail="node not found")
    existing_names = existing_interface_names(db, node_id)
    candidates = list(
        db.scalars(
            select(models.ImportCandidate)
            .options(load_only(
                models.ImportCandidate.id, models.ImportCandidate.node_id, models.ImportCandidate.path,
                models.ImportCandidate.interface_name, models.ImportCandidate.warnings, models.ImportCandidate.imported,
            ))
            .where(
                models.ImportCandidate.node_id == node_id,
                models.ImportCandidate.imported.is_(False),
            )
            .order_by(models.ImportCandidate.id.desc())
        )
    )
    return [candidate for candidate in candidates if candidate.interface_name not in existing_names]


@router.post("/api/nodes/{node_id}/wireguard/import", response_model=schemas.InterfaceRead)
def import_candidate(
    node_id: PathId,
    payload: schemas.ImportRequest,
    db: Session = Depends(get_db),
) -> models.WireGuardInterface:
    """把某个导入候选保存为 Link42 中的未接管接口。"""
    ensure_sqlite_transaction(db, immediate=True)
    candidate = db.get(models.ImportCandidate, payload.candidate_id, with_for_update=True, populate_existing=True)
    if candidate is None or candidate.node_id != node_id:
        raise HTTPException(status_code=404, detail="import candidate not found")
    if candidate.imported:
        raise HTTPException(status_code=409, detail="candidate already imported")

    parsed = normalize_import_candidate_parsed(candidate.parsed)
    if parsed is None:
        raise HTTPException(status_code=409, detail="import candidate data is invalid")
    ensure_unique_interface_name(db, node_id, parsed["name"])
    import_warnings = list(parsed.get("warnings", []))
    if len(parsed.get("peers", [])) > 1:
        import_warnings.append(
            "此配置包含多个 Peer，已按观察模式导入；请拆分为单对端配置后再接管管理。"
        )
    interface = models.WireGuardInterface(
        node_id=node_id,
        name=parsed["name"],
        tunnel_ips=parsed.get("addresses", []),
        listen_port=parsed.get("listen_port"),
        private_key_ref=imported_secret_ref(parsed.get("private_key")),
        private_key_value=parsed.get("private_key"),
        mtu=parsed.get("mtu"),
        fwmark=parsed.get("fwmark"),
        table_name=parsed.get("table"),
        dns=parsed.get("dns", []),
        pre_up=parsed.get("pre_up", []),
        post_up=parsed.get("post_up", []),
        pre_down=parsed.get("pre_down", []),
        post_down=parsed.get("post_down", []),
        source="imported",
        managed=False,
        deployed_config=candidate.parsed.get("raw_config"),
        import_path=candidate.path,
        extras=imported_extras(parsed),
        warnings=import_warnings,
    )

    # 先用条件更新原子认领候选，避免两个并发请求都通过上面的快照检查，
    # 随后各自创建出一份相同的接口。后续任意异常都会回滚这次认领。
    claimed = db.execute(
        update(models.ImportCandidate)
        .where(
            models.ImportCandidate.id == candidate.id,
            models.ImportCandidate.node_id == node_id,
            models.ImportCandidate.imported.is_(False),
        )
        .values(imported=True)
        .execution_options(synchronize_session="fetch")
    )
    if affected_rows(claimed) != 1:
        raise HTTPException(status_code=409, detail="candidate already imported")
    candidate.imported = True

    db.add(interface)
    flush_unique_or_conflict(db, "interface name already exists on node")
    for peer_data in parsed.get("peers", [])[:1]:
        # 第一版只管理点对点配置；多 Peer 导入时只保留第一条用于观察，接管会被校验拦住。
        endpoint_host, endpoint_port = split_endpoint(peer_data.get("endpoint"))
        db.add(
            models.WireGuardPeer(
                interface_id=interface.id,
                public_key=peer_data.get("public_key") or "",
                preshared_key_ref=imported_secret_ref(peer_data.get("preshared_key")),
                preshared_key_value=peer_data.get("preshared_key"),
                endpoint_host=endpoint_host,
                endpoint_port=endpoint_port,
                allowed_ips=peer_data.get("allowed_ips", []),
                persistent_keepalive=peer_data.get("persistent_keepalive"),
                source="imported",
                extras=imported_extras(peer_data),
                warnings=peer_data.get("warnings", []),
            )
        )
    db.commit()
    db.refresh(interface)
    return interface


@router.post("/api/wireguard/interfaces/{interface_id}/take-over", response_model=schemas.ChangePlanRead)
@router.post("/api/wireguard/configs/{interface_id}/take-over", response_model=schemas.ChangePlanRead)
def take_over_imported_interface(interface_id: PathId, db: Session = Depends(get_db)) -> models.ChangePlan:
    """为导入配置生成接管计划，确认后才会覆盖节点配置。"""
    ensure_sqlite_transaction(db, immediate=True)
    interface = db.scalar(
        select(models.WireGuardInterface)
        .options(selectinload(models.WireGuardInterface.peers))
        .where(models.WireGuardInterface.id == interface_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if interface is None:
        raise HTTPException(status_code=404, detail="interface not found")
    require_online_node(db, interface.node_id)
    if interface.source != "imported":
        raise HTTPException(status_code=400, detail="only imported interfaces need takeover")
    if interface.managed:
        raise HTTPException(status_code=409, detail="imported interface has already been taken over")
    require_single_peer_import(interface)
    enabled_peer_count = count_enabled_peers(interface)
    if enabled_peer_count != 1:
        raise HTTPException(
            status_code=400,
            detail="imported config must have exactly one enabled peer before takeover",
        )

    if interface.deployed_config:
        # 已导入的 wg-quick 文件本来就在节点上；接管只是改变 Link42 管理状态，不应重写文件。
        interface.managed = True
        plan = models.ChangePlan(
            title=f"Take over WireGuard interface {interface.name}",
            summary=(
                f"Use existing wg-quick config for node {interface.node_id} interface {interface.name}"
            ),
            status="succeeded",
            affected_node_ids=[interface.node_id],
            diff="",
            payload={},
            confirmed_at=utc_now(),
        )
        db.add(plan)
        db.commit()
        db.refresh(plan)
        return plan

    task_payload, diff = deployment_preview(interface, takeover=True)
    driver = connection_driver_for_interface(interface)
    plan = models.ChangePlan(
        title=f"Take over WireGuard interface {interface.name}",
        summary=f"Back up and replace imported config for node {interface.node_id} interface {interface.name}",
        affected_node_ids=[interface.node_id],
        diff=diff,
        payload={
            "task_type": driver.tasks.apply_config,
            "task_payload": task_payload,
            "post_confirm": {"set_interface_managed": interface.id},
        },
    )
    db.add(plan)
    db.commit()
    db.refresh(plan)
    return plan
