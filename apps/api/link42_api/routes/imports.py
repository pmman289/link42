"""扫描配置、观察导入与接管计划。"""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, HTTPException
from link42_common.connection_types import WIREGUARD_TASKS
from link42_common.time import utc_now
from link42_wireguard import parse_wg_quick
from sqlalchemy import select, update
from sqlalchemy.orm import Session, load_only, selectinload

from .. import models, schemas
from ..connection_drivers import connection_driver_for_interface
from ..database import ensure_sqlite_transaction, get_db
from ..database_results import affected_rows
from ..import_candidates import (
    existing_interface_names,
    import_snapshot,
    imported_extras,
    normalize_import_candidate_parsed,
    require_current_import,
    valid_import_config,
    valid_import_path,
)
from ..interface_lifecycle import ensure_unique_interface_name
from ..node_runtime import (
    node_uses_openwrt_uci,
    require_online_node,
    require_task_supported,
)
from ..node_tasks import enqueue_node_task, lock_node
from ..revisions import RevisionHeader, check_revision, wireguard_revision
from ..schemas.validation import PathId, _validate_linux_interface_name, _validate_wireguard_key
from ..task_summary import summarize_agent_task
from ..wireguard_configs import imported_secret_ref, validate_wireguard_ipv6_mtu
from ..wireguard_plans import require_single_peer_import
from ..wireguard_service import count_enabled_peers, deployment_preview, split_endpoint
from ..write_conflicts import commit_unique_or_conflict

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
    # 观察记录可以离线创建，但不能导入已退役节点的残留候选。锁顺序与扫描上报一致。
    lock_node(db, node_id)
    candidate = db.scalar(
        select(models.ImportCandidate)
        .where(models.ImportCandidate.node_id == node_id, models.ImportCandidate.id == payload.candidate_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if candidate is None:
        raise HTTPException(status_code=404, detail="import candidate not found")
    if candidate.imported:
        raise HTTPException(status_code=409, detail="candidate already imported")

    parsed = normalize_import_candidate_parsed(candidate.parsed)
    if parsed is None or parsed["name"] != candidate.interface_name or not valid_import_path(candidate.path):
        raise HTTPException(status_code=409, detail="import candidate data is invalid")
    ensure_unique_interface_name(db, node_id, parsed["name"])
    import_warnings = list(parsed["warnings"])
    raw = parsed["raw_config"]
    if len(parsed["peers"]) > 1 or (raw and len(parse_wg_quick(raw).peers) > 1):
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
        deployed_config=raw,
        import_path=candidate.path,
        runtime_status="unknown",
        extras={**imported_extras(parsed), "import_snapshot": import_snapshot(parsed)},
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
    for peer_data in parsed["peers"][:1]:
        # 点对点模型只保存首条 Peer 供观察，接管时再核对原始文件。
        endpoint_host, endpoint_port = split_endpoint(peer_data.get("endpoint"))
        interface.peers.append(
            models.WireGuardPeer(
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
    db.add(interface)
    commit_unique_or_conflict(db, "failed to import interface or peer")
    db.refresh(interface)
    return interface


@router.post("/api/wireguard/interfaces/{interface_id}/take-over", response_model=schemas.ChangePlanRead)
@router.post("/api/wireguard/configs/{interface_id}/take-over", response_model=schemas.ChangePlanRead)
def take_over_imported_interface(
    interface_id: PathId, db: Session = Depends(get_db), revision: RevisionHeader = None,
) -> models.ChangePlan:
    """为导入配置生成接管计划，确认后才会覆盖节点配置。"""
    ensure_sqlite_transaction(db, immediate=True)
    # 与转受管连接保持一致的节点、接口锁顺序，再核对当前节点的归属。
    node_id = db.scalar(
        select(models.WireGuardInterface.node_id).where(models.WireGuardInterface.id == interface_id)
    )
    if node_id is None:
        raise HTTPException(status_code=404, detail="interface not found")
    node = require_online_node(db, node_id, writing=True)
    interface = db.scalar(
        select(models.WireGuardInterface)
        .options(selectinload(models.WireGuardInterface.peers))
        .where(models.WireGuardInterface.id == interface_id, models.WireGuardInterface.node_id == node.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if interface is None:
        raise HTTPException(status_code=404, detail="interface not found")
    if revision is not None:
        check_revision(revision, wireguard_revision(interface))
    if interface.source != "imported":
        raise HTTPException(status_code=400, detail="only imported interfaces need takeover")
    if interface.managed:
        raise HTTPException(status_code=409, detail="imported interface has already been taken over")
    if node_uses_openwrt_uci(node):
        raise HTTPException(status_code=409, detail="OpenWrt UCI nodes do not support wg-quick takeover")
    require_task_supported(node, WIREGUARD_TASKS.apply_config)
    if interface.deployed_config is not None and not valid_import_config(interface.deployed_config):
        raise HTTPException(status_code=409, detail="imported config is invalid")
    require_single_peer_import(interface)
    require_current_import(db, interface)
    enabled_peer_count = count_enabled_peers(interface)
    if enabled_peer_count != 1:
        raise HTTPException(
            status_code=400,
            detail="imported config must have exactly one enabled peer before takeover",
        )
    try:
        if _validate_linux_interface_name(interface.name) != interface.name:
            raise ValueError("interface name contains whitespace")
        peer = next(peer for peer in interface.peers if peer.enabled)
        _validate_wireguard_key(peer.public_key or "", "WireGuard public key")
    except ValueError as exc:
        raise HTTPException(status_code=409, detail="imported config is invalid") from exc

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

    # 早期记录可能没有原始文件，只允许确认一份可实际渲染的部署草稿。
    try:
        validate_wireguard_ipv6_mtu(interface.mtu, interface.tunnel_ips)
        task_payload, diff = deployment_preview(interface, takeover=True)
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=409, detail="imported config is invalid") from exc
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
