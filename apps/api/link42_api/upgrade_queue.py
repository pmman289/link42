"""单节点和分批发布使用同一个任务构造器和领取时复核机制。"""

from uuid import uuid4

from fastapi import HTTPException
from sqlalchemy.orm import Session

from . import models, schemas
from .agent_releases import agent_release_download_url, agent_upgrade_platform, controller_url_for_agent
from .node_runtime import parse_version, require_task_supported


def new_upgrade_task(
    db: Session, node: models.Node, plan: schemas.AgentUpgradePlan, *, force: bool = False,
) -> models.AgentTask:
    if plan.upgrade_mode != "self_upgrade" or not plan.target_version or not plan.matched_platform or not plan.matched_asset:
        raise HTTPException(status_code=409, detail=plan.reason or "agent self upgrade is not available")
    require_task_supported(node, "agent.self_upgrade")
    controller_url = controller_url_for_agent(db, node)
    if not controller_url:
        raise HTTPException(status_code=400, detail="controller url is required before agent upgrade")
    asset = plan.matched_asset
    return models.AgentTask(
        node_id=node.id,
        type="agent.self_upgrade",
        dedup_key=f"node:{node.id}:agent.self_upgrade",
        payload={
            "upgrade_id": uuid4().hex,
            "current_version": node.agent_version,
            "target_version": plan.target_version,
            "force": force,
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
