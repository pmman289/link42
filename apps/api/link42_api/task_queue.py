"""按配置实例合并任务，并按队列优先级领取可以执行的快照。"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import datetime
from typing import NamedTuple

from link42_common.agent_protocol import AGENT_MUTATING_TASKS, AGENT_TASK_PAYLOAD_LIMIT
from link42_common.connection_types import (
    GRE_START_WITH_CONFIG, GRE_TASKS,
)
from link42_common.time import utc_now
from sqlalchemy import case, func, literal, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Bundle, Session

from . import models
from .agent_releases import agent_upgrade_snapshot_error
from .connection_state import GUARDED_WRITES
from .database import transaction_savepoint
from .database_results import affected_rows
from .looking_glass_permissions import cancel_unauthorized_queries
from .node_runtime import node_supports_mimic_platform, node_uses_openwrt_uci, parse_version
from .task_identity import ConfigTarget, candidate_target, config_identity, legacy_document, task_dependency_id, task_targets
from .task_lifecycle import (
    fail_active_task,
    is_task_ready_for_poll,
    prefetch_task_dependencies,
    update_change_plan_task_status,
)
from .upgrade_progress import WAITING_FOR_RESTART
from .upgrade_selection import batch_claim_error
from .wireguard_ownership import guard_error

logger = logging.getLogger("link42.api.tasks")
# 单任务最大体积与 Agent 的有界响应读取上限配合。
MAX_AGENT_TASK_PAYLOAD_BYTES = AGENT_TASK_PAYLOAD_LIMIT


def find_config_task(
    db: Session,
    target: ConfigTarget,
    types: list[str],
    statuses: list[str],
) -> models.AgentTask | None:
    """同时核对节点、配置和实例标识，旧实例尚未执行的清理任务不能被新配置复用。"""

    query = (
        select(models.AgentTask)
        .where(
            models.AgentTask.node_id == target.node_id,
            models.AgentTask.type.in_(types),
            models.AgentTask.status.in_(statuses),
            candidate_target(db, target),
        )
        .order_by(models.AgentTask.id.desc())
        .execution_options(populate_existing=True, yield_per=16)
    )
    return next((task for task in db.scalars(query) if task_targets(task, target)), None)


def cancel_pending_config_tasks(
    db: Session, target: ConfigTarget, types: list[str], reason: str,
) -> int:
    """按配置实例和节点取消待执行任务，领取已成功的任务由后续停止等待。"""

    candidates = db.scalars(
        select(models.AgentTask).where(
            models.AgentTask.node_id == target.node_id,
            models.AgentTask.type.in_(types),
            models.AgentTask.status == "pending",
            candidate_target(db, target),
        )
    )
    tasks = [task for task in candidates if task_targets(task, target)]
    if not tasks:
        return 0
    cancelled = db.execute(
        update(models.AgentTask)
        .where(models.AgentTask.id.in_([task.id for task in tasks]), models.AgentTask.status == "pending")
        .values(status="cancelled", result={"status": "cancelled", "reason": reason}, finished_at=utc_now())
        .execution_options(synchronize_session="fetch")
    )
    for plan_id in {task.change_plan_id for task in tasks if task.change_plan_id is not None}:
        plan = db.get(models.ChangePlan, plan_id)
        if plan is not None:
            update_change_plan_task_status(db, plan)
    return affected_rows(cancelled)


def _refresh_pending(
    db: Session, pending: models.AgentTask, task: models.AgentTask,
) -> bool:
    """仅替换尚未领取的任务，已有的清理顺序不能因为再次编辑而丢失。"""

    payload = dict(task.payload)
    dependency = task_dependency_id(pending)
    if dependency is not None:
        payload.setdefault("depends_on_task_id", dependency)
    refreshed = db.execute(
        update(models.AgentTask)
        .where(
            models.AgentTask.id == pending.id,
            models.AgentTask.node_id == task.node_id,
            models.AgentTask.status == "pending",
        )
        .values(payload=payload)
        .execution_options(synchronize_session="fetch")
    )
    if affected_rows(refreshed) == 1:
        return True
    db.refresh(pending)
    return False


def enqueue_config_task(
    db: Session,
    target: ConfigTarget,
    task: models.AgentTask,
    pending: models.AgentTask | None,
    *,
    update_pending_payload: bool,
    queue_after_running: bool,
) -> tuple[bool, models.AgentTask]:
    """两种协议共用入队、条件更新及唯一索引冲突处理，不提交调用方事务。"""

    if pending is not None:
        if not update_pending_payload:
            return False, pending
        if _refresh_pending(db, pending, task):
            return True, pending

    running = find_config_task(db, target, [task.type], ["running"])
    if running is not None:
        if not queue_after_running:
            return False, running
        task.payload.setdefault("depends_on_task_id", running.id)

    task.dedup_key = f"{config_identity(target)}:{task.type}"
    try:
        with transaction_savepoint(db):
            db.add(task)
            db.flush()
    except IntegrityError:
        existing = find_config_task(db, target, [task.type], ["pending", "running"])
        if existing is None or existing.dedup_key != task.dedup_key:
            raise
        if update_pending_payload and existing.status == "pending":
            if _refresh_pending(db, existing, task):
                return True, existing
        if queue_after_running and existing.status == "running":
            # 并发请求已经完成插入且 Agent 已领取，保留旧快照并排队最新版本。
            task.payload["depends_on_task_id"] = existing.id
            with transaction_savepoint(db):
                db.add(task)
                db.flush()
            return True, task
        return False, existing
    return True, task


class _Candidate(NamedTuple):
    id: int
    type: str
    priority: int
    queue: str
    bound: bool


def prefetch_task_candidates(db: Session, node_id: int, page_size: int) -> Iterator[list[_Candidate]]:
    """在心跳写锁前预读首页，取得写锁后按队列、优先级、ID 分批读取其余任务。"""

    task = models.AgentTask
    order = (task.queue == "query", task.priority, task.id)
    # 绑定配置实例的写入在节点撤回能力后必须结案，不能日后自动重放。
    # 旧的无目标探测任务仍可等候能力协商，不读出这些任务的配置正文。
    bound = (
        task.dedup_key.is_not(None) | task.change_plan_id.is_not(None)
        | task.payload["config_identity"].as_string().is_not(None)
        | task.payload["ipam_owner"].as_string().is_not(None) | legacy_document(db, task)
    )
    columns: Bundle[tuple[int, str, int, str, bool]] = Bundle(
        "candidate", task.id, task.type, task.priority, task.queue, bound,
    )
    query = (
        select(columns)
        .where(task.node_id == node_id, task.status == "pending")
        .order_by(*order)
    )

    def pages(page: list[_Candidate]) -> Iterator[list[_Candidate]]:
        if not page:
            return
        yield page
        if len(page) < page_size:
            return
        # 其余任务只排序一次。排除首页 ID 而非用可空旧优先级比较游标，
        # 也避免因首页部分任务已被领取或回收而跳过后面的工作。
        remaining = query.where(task.id.not_in([item.id for item in page])).execution_options(yield_per=page_size)
        rows = db.scalars(remaining)
        try:
            for group in rows.partitions(page_size):
                yield [_Candidate(*row) for row in group]
        finally:
            rows.close()

    return pages([_Candidate(*row) for row in db.scalars(query.limit(page_size))])


def _valid_payload(db: Session, task: models.AgentTask, now: datetime) -> bool:
    """孤立损坏或过大的历史任务，避免整批响应无法序列化。"""

    if not isinstance(task.payload, dict):
        issue = {"error": "agent task payload must be an object"}
    else:
        try:
            encoded = json.dumps(task.payload, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
            if len(encoded.encode("utf-8")) <= MAX_AGENT_TASK_PAYLOAD_BYTES:
                return True
        except (TypeError, ValueError, OverflowError, RecursionError):
            pass
        issue = {"error": "agent task payload exceeds response size limit", "max_bytes": MAX_AGENT_TASK_PAYLOAD_BYTES}
    fail_active_task(db, task, now, issue, expected_status="pending")
    logger.warning("Agent 任务内容异常 task_id=%s", task.id)
    return False


def _snapshot_error(db: Session, node: models.Node, task: models.AgentTask) -> str | None:
    """领取前复查部署参数要求的能力，已失效的动作必须明确失败，仍允许清理旧配置。"""

    if task.type == "agent.self_upgrade":
        return batch_claim_error(db, node, task) or agent_upgrade_snapshot_error(db, node, task)
    payload = task.payload
    capabilities = node.agent_capabilities or []
    if task.type in GUARDED_WRITES:
        return guard_error(node, payload)
    if "requires_uci_backend" in payload and payload["requires_uci_backend"] != node_uses_openwrt_uci(node):
        return "connection backend changed"
    if (
        task.type in (GRE_TASKS.stop, GRE_TASKS.status) and payload.get("previous_interface_name")
        and payload.get("previous_control_separate") is not True and parse_version(node.agent_version) < (0, 7, 0)
    ):
        return "agent requires separate GRE tasks for the previous interface"
    if task.type in (GRE_TASKS.apply_config, GRE_TASKS.start):
        if (
            task.type == GRE_TASKS.start and payload.get("start_with_config") is True
            and GRE_START_WITH_CONFIG not in capabilities
        ):
            return "agent no longer supports GRE startup with configuration"
        outer = (payload.get("outer_local_ip"), payload.get("outer_remote_ip"))
        ipv6 = payload.get("outer_ip_version") == 6 or any(isinstance(ip, str) and ":" in ip for ip in outer)
        if (ipv6 or payload.get("encaplimit") is not None) and "gre.ipv6.encaplimit" not in capabilities:
            return "agent no longer supports GRE over IPv6 encaplimit control"
    if task.type in {"middleware.udp2raw.apply", "middleware.udp2raw.start"}:
        if payload.get("raw_mode") == "icmp" and "middleware.udp2raw.icmp" not in capabilities:
            return "agent no longer supports udp2raw ICMP mode"
    if task.type == "middleware.install" and payload.get("plugin") == "udp2raw":
        if "middleware.udp2raw" not in capabilities:
            return "agent no longer supports udp2raw"
    install_mimic = task.type == "middleware.install" and payload.get("plugin") == "mimic"
    if install_mimic or task.type in {"middleware.mimic.apply", "middleware.mimic.start"}:
        if install_mimic and "middleware.install.mimic" not in capabilities:
            return "agent no longer supports installing mimic"
        _, reason = node_supports_mimic_platform(node)
        return reason
    return None


def _write_targets(
    task_type: str, interface_id: object, endpoint_id: object, *, uci: bool,
) -> Iterator[tuple[str, int]]:
    """一个任务可同时占用设备和节点共享资源。读取任务不占写锁。"""

    if task_type not in AGENT_MUTATING_TASKS:
        return
    if task_type.startswith("node_plugin.bird."):
        # BIRD 校验与应用共用配置目录，不能同时替换文件。
        yield ("bird", 0)
    if task_type.startswith("middleware."):
        # 安装、重写实例清单和服务重载会影响同节点的其他接口。
        yield ("middleware", 0)
    if uci and task_type.startswith(("wireguard.", "gre.")):
        # 两种协议共同修改并提交 /etc/config/network，失败时还会恢复旧文件。
        yield ("uci-network", 0)
    if task_type.startswith(("wireguard.", "middleware.")) and type(interface_id) is int:
        yield ("wg", interface_id)
    if task_type.startswith("gre.") and type(endpoint_id) is int:
        yield ("gre", endpoint_id)


@dataclass
class _RunningWork:
    """节点级自升级独占执行，普通写任务只独占各自的设备或配置目录。"""

    busy: bool = False
    upgrading: bool = False
    targets: set[tuple[str, int]] = field(default_factory=set)


def _running_work(db: Session, node_id: int, *, uci: bool) -> _RunningWork:
    """通常只读类型和目标 ID。早期整列密文无法直接提取 ID，单独读取。"""

    task = models.AgentTask
    legacy = (
        case((func.json_type(task.payload) == "text", task.payload))
        if db.get_bind().dialect.name == "sqlite" else literal(None)
    )
    rows = db.execute(
        select(
            task.type, task.payload["interface_id"].as_integer(),
            task.payload["connection_endpoint_id"].as_integer(), legacy,
        )
        .where(task.node_id == node_id, task.status == "running")
    )
    work = _RunningWork()
    for kind, interface_id, endpoint_id, payload in rows:
        work.busy = True
        if kind == "agent.self_upgrade":
            work.upgrading = True
        if isinstance(payload, dict):
            interface_id = payload.get("interface_id")
            endpoint_id = payload.get("connection_endpoint_id")
        work.targets.update(_write_targets(kind, interface_id, endpoint_id, uci=uci))
    return work


def claim_ready_tasks(
    db: Session,
    node: models.Node,
    now: datetime,
    supported: Callable[[models.Node, str], bool],
    *,
    candidates: Iterator[list[_Candidate]],
    has_running: bool,
    batch_size: int,
) -> list[models.AgentTask]:
    """先筛选能力，再锁定并核对当前快照，只返回本轮真正领取的任务。"""

    if node.agent_update_status in WAITING_FOR_RESTART:
        return []
    uci = node_uses_openwrt_uci(node) or "gre.openwrt-uci" in (node.agent_capabilities or [])
    tasks: list[models.AgentTask] = []
    running = None if has_running else _RunningWork()
    supported_types: dict[str, bool] = {}
    for page in candidates:
        for kind in {item.type for item in page}.difference(supported_types):
            supported_types[kind] = supported(node, kind)
        # 升级、安装还会在节点上显示排队状态。基础能力消失时也要结束这些任务。
        eligible = {
            item.id: (item.type, item.queue, item.priority)
            for item in page if (
                supported_types[item.type] or item.type in {"agent.self_upgrade", "middleware.install"}
                or (item.bound and item.type in AGENT_MUTATING_TASKS)
            )
        }
        if not eligible:
            continue
        # SQLite 在心跳写入后持有写锁。其他数据库通过 FOR UPDATE 保护依赖与领取。
        db.flush()
        cancel_unauthorized_queries(db, {task.id for task in page if task.queue == "query"}, now)
        if running is None:
            running = _running_work(db, node.id, uci=uci)
            if running.upgrading:
                return []
        current = db.scalars(
            select(models.AgentTask)
            .where(
                models.AgentTask.id.in_(eligible.keys()),
                models.AgentTask.node_id == node.id,
                models.AgentTask.status == "pending",
            )
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        by_id = {task.id: task for task in current}
        dependencies = prefetch_task_dependencies(db, node.id, by_id.values())
        for task_id, expected in eligible.items():
            task = by_id.get(task_id)
            # 不能沿用预读时另一类任务的能力或查询授权。
            if task is None or (task.type, task.queue, task.priority) != expected:
                continue
            if not _valid_payload(db, task, now):
                continue
            if not is_task_ready_for_poll(db, task, now, dependencies=dependencies):
                continue
            error = (
                _snapshot_error(db, node, task) if supported_types[task.type]
                else f"agent no longer supports task: {task.type}"
            )
            if error:
                fail_active_task(db, task, now, {"error": error}, expected_status="pending")
                continue
            upgrade = task.type == "agent.self_upgrade"
            if upgrade and (tasks or running.busy):
                # 遇到可升级的任务后停止本轮后续派发，让已领取的工作先排空。
                return tasks
            targets = set(_write_targets(
                task.type, task.payload.get("interface_id"), task.payload.get("connection_endpoint_id"), uci=uci,
            ))
            if not running.targets.isdisjoint(targets):
                # 共享服务正忙时，后续设备操作不能越过本接口已经就绪的写入。
                # 只保留接口顺序，不把尚未开始的工作算作另一个共享服务的占用者。
                running.targets.update(key for key in targets if key[0] in {"wg", "gre"})
                continue
            claimed = db.execute(
                update(models.AgentTask)
                .where(
                    models.AgentTask.id == task.id,
                    models.AgentTask.node_id == node.id,
                    models.AgentTask.status == "pending",
                )
                .values(status="running", started_at=now)
                .execution_options(synchronize_session="fetch")
            )
            if affected_rows(claimed) == 1:
                tasks.append(task)
                running.targets.update(targets)
                if upgrade or len(tasks) == batch_size:
                    return tasks
    return tasks
