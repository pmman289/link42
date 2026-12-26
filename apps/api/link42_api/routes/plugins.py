"""节点插件发现、受控动作及安装。"""

from __future__ import annotations

import hashlib
import json
import logging

from fastapi import APIRouter, Depends, HTTPException
from link42_common.agent_protocol import AGENT_TASK_PAYLOAD_LIMIT
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .. import models, schemas
from ..database import get_db, transaction_savepoint
from ..middleware_deployment import require_mimic_install_supported
from ..node_plugins import NODE_PLUGINS, get_node_plugin
from ..node_plugins.base import NodePluginContext
from ..node_runtime import (
    node_runtime_status,
    require_online_node,
    require_task_supported,
)
from ..node_tasks import enqueue_node_task, lock_node
from ..revisions import RevisionHeader, check_revision, node_revision
from ..schemas.validation import PathId
from ..task_summary import summarize_agent_task

router = APIRouter(tags=["节点插件"])
logger = logging.getLogger(__name__)


@router.get("/api/node-plugins", response_model=list[schemas.NodePluginRead])
def list_node_plugins() -> list[dict[str, object]]:
    """列出主控内置节点插件。"""

    return [plugin.describe() for plugin in NODE_PLUGINS.values()]


@router.get("/api/nodes/{node_id}/plugins", response_model=list[schemas.NodePluginStatusRead])
def list_node_plugins_for_node(node_id: PathId, db: Session = Depends(get_db)) -> list[dict[str, object]]:
    """列出指定节点可用的插件和能力缺口。"""

    node = db.get(models.Node, node_id)
    if node is None:
        raise HTTPException(status_code=404, detail="node not found")
    context = NodePluginContext(node=node, db=db)
    display_status = node_runtime_status(node)
    return [
        {**plugin.status_for_node(context), "node_status": display_status}
        for plugin in NODE_PLUGINS.values()
    ]


@router.post("/api/nodes/{node_id}/plugins/{plugin_type}/{action}", response_model=schemas.NodePluginActionResult)
def request_node_plugin_action(
    node_id: PathId,
    plugin_type: str,
    action: str,
    payload: schemas.NodePluginActionRequest,
    db: Session = Depends(get_db),
    revision: RevisionHeader = None,
) -> schemas.NodePluginActionResult:
    """创建节点插件任务。"""

    node = lock_node(db, node_id)
    if revision is not None:
        check_revision(revision, node_revision(node))
    plugin = get_node_plugin(plugin_type)
    if plugin is None:
        raise HTTPException(status_code=404, detail="plugin not found")
    if action not in plugin.actions:
        raise HTTPException(status_code=404, detail="plugin action not found")
    if node_runtime_status(node) != "online":
        raise HTTPException(status_code=409, detail="node is offline")
    context = NodePluginContext(node=node, db=db)
    status = plugin.status_for_node(context)
    if not status["version_supported"]:
        raise HTTPException(status_code=409, detail="agent does not support plugin version")
    if status["missing_capabilities"]:
        raise HTTPException(status_code=409, detail="plugin is not supported by this node")
    try:
        cleaned_payload = plugin.validate_payload(action, payload.payload, context)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    task_spec = plugin.build_task(action, cleaned_payload, context)
    require_task_supported(node, task_spec.task_type)
    # 页面重复点击或自动重试不应无限堆积完全相同的只读/插件任务。
    # 运行中的任务仍允许在需要时再次排队；数据库唯一索引只约束 pending。
    body = json.dumps(
        task_spec.payload, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":"),
    ).encode("utf-8")
    if len(body) > AGENT_TASK_PAYLOAD_LIMIT:
        raise HTTPException(status_code=413, detail="plugin task payload exceeds agent limit")
    payload_fingerprint = hashlib.sha256(body).hexdigest()
    dedup_key = f"plugin:{node_id}:{task_spec.task_type}:{payload_fingerprint}"
    task = models.AgentTask(
        node_id=node_id,
        type=task_spec.task_type,
        payload=task_spec.payload,
        dedup_key=dedup_key,
    )
    try:
        with transaction_savepoint(db):
            db.add(task)
            db.flush()
    except IntegrityError:
        existing = db.scalar(
            select(models.AgentTask).where(
                models.AgentTask.dedup_key == dedup_key,
                models.AgentTask.status == "pending",
            )
        )
        if existing is None:
            raise
        task = existing
        logger.info(
            "复用已有节点插件任务 node_id=%s plugin=%s action=%s task=%s",
            node_id,
            plugin_type,
            action,
            summarize_agent_task(task),
        )
        return schemas.NodePluginActionResult(
            task_id=task.id,
            plugin_type=plugin_type,
            action=action,
            status=task.status,
            message="插件任务已存在",
        )
    db.commit()
    db.refresh(task)
    logger.info(
        "创建节点插件任务 node_id=%s plugin=%s action=%s task=%s",
        node_id,
        plugin_type,
        action,
        summarize_agent_task(task),
    )
    return schemas.NodePluginActionResult(
        task_id=task.id,
        plugin_type=plugin_type,
        action=action,
        status=task.status,
        message="插件任务已创建",
    )


@router.post("/api/nodes/{node_id}/middleware/{plugin}/install", response_model=schemas.TaskRequestResult)
def install_node_middleware(
    node_id: PathId,
    plugin: str,
    db: Session = Depends(get_db),
    revision: RevisionHeader = None,
) -> schemas.TaskRequestResult:
    """为节点创建中间层插件安装任务。"""

    node = require_online_node(db, node_id, writing=True)
    if revision is not None:
        check_revision(revision, node_revision(node))
    if plugin != "mimic":
        raise HTTPException(status_code=404, detail="middleware plugin not found")
    if "middleware.mimic" in set(node.agent_capabilities or []):
        node.middleware_install_status = "mimic_ready"
        db.commit()
        logger.info("mimic 已安装，跳过安装任务 node_id=%s", node.id)
        return schemas.TaskRequestResult(task_id=None, status="succeeded", message="mimic already installed")
    require_mimic_install_supported(node)
    task = models.AgentTask(
        node_id=node.id,
        type="middleware.install",
        status="pending",
        dedup_key=f"node:{node.id}:middleware.install:mimic",
        payload={
            "plugin": "mimic",
            "source": "github_latest",
            "repo": "hack3ric/mimic",
            "allow_prerelease": False,
            "github_proxy_url": node.github_proxy_url,
        },
    )
    task, created = enqueue_node_task(db, task)
    node.middleware_install_status = "mimic_installing"
    result = schemas.TaskRequestResult(
        task_id=task.id, status=task.status,
        message="mimic install task queued" if created else "middleware install task already queued",
    )
    logger.info("中间层安装任务 node_id=%s plugin=%s task=%s", node.id, plugin, summarize_agent_task(task))
    db.commit()
    return result
