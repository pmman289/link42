"""WireGuard 扫描候选的规范化、批量合并和重新导入。"""
from __future__ import annotations

from datetime import datetime
import hashlib
import json
from typing import Any, TypeGuard

from fastapi import HTTPException
from link42_common.connection_types import WIREGUARD_TASKS
from sqlalchemy import ColumnElement, select
from sqlalchemy.orm import Session, load_only

from . import models
from .database import ensure_sqlite_transaction
from .schemas import validation
from .wireguard_service import split_endpoint

MAX_CONFIG_BYTES = 512 * 1024
MAX_SCAN_CANDIDATES = 1000


def import_snapshot(parsed: dict[str, Any]) -> str:
    """保留导入时的依据。老版本没有文件正文时使用规范化后的解析结果。"""

    raw = parsed.get("raw_config") or json.dumps(parsed, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def require_current_import(db: Session, interface: models.WireGuardInterface) -> None:
    """接管及替换必须匹配最近的已认领候选，不能按旧观察记录覆盖已变动的文件。"""

    extras = interface.extras if isinstance(interface.extras, dict) else {}
    if not interface.import_path and not extras.get("import_snapshot"):
        return  # 早期手工迁入的记录没有可对应的扫描路径。
    conflict = HTTPException(status_code=409, detail="import source has changed or is missing")
    current = db.scalar(
        select(models.ImportCandidate).where(
            models.ImportCandidate.node_id == interface.node_id,
            models.ImportCandidate.path == interface.import_path,
            models.ImportCandidate.interface_name == interface.name,
            models.ImportCandidate.imported.is_(True),
        ).with_for_update().execution_options(populate_existing=True)
    )
    if current is None or not isinstance(current.parsed, dict) or current.parsed.get("unavailable"):
        raise conflict
    parsed = normalize_import_candidate_parsed(current.parsed)
    if (
        not parsed or parsed["name"] != interface.name or len(parsed["peers"]) > 1
        or parsed["raw_config"] != interface.deployed_config
        or ("import_snapshot" in extras and import_snapshot(parsed) != extras["import_snapshot"])
    ):
        raise conflict


def mark_import_candidate_available_for_interface(
    db: Session,
    interface: models.WireGuardInterface,
    *,
    remove: bool = False,
) -> bool:
    """撤销观察时释放候选。同步清理文件时原扫描结果已经失效，须重新扫描。"""

    if interface.source != "imported" or not interface.import_path:
        return False
    ensure_sqlite_transaction(db, immediate=True)
    candidate = db.scalar(
        select(models.ImportCandidate)
        .where(
            models.ImportCandidate.node_id == interface.node_id,
            models.ImportCandidate.path == interface.import_path,
            models.ImportCandidate.imported.is_(True),
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if candidate is None:
        return False
    if remove or not isinstance(candidate.parsed, dict) or candidate.parsed.get("unavailable"):
        db.delete(candidate)
    else:
        candidate.imported = False
    return True


def existing_interface_names(
    db: Session, node_id: int, *, scan_started_at: datetime | None = None,
) -> set[str]:
    """同一节点上的各协议设备共用接口名，正在清理的文件也不能重新缓存。"""

    names = select(models.WireGuardInterface.name).where(models.WireGuardInterface.node_id == node_id)
    endpoints = select(models.ConnectionEndpoint.interface_name).where(models.ConnectionEndpoint.node_id == node_id)
    hold = models.ConnectionCleanup
    reserved = set(db.scalars(names.union(
        endpoints,
        select(hold.interface_name).where(hold.node_id == node_id),
        select(hold.previous_name).where(hold.node_id == node_id, hold.previous_name.is_not(None)),
    )))
    task = models.AgentTask
    active: ColumnElement[bool] = task.status.in_(["pending", "running"])
    if scan_started_at is not None:
        # 同轮领取的删除任务可能先上报成功。扫描结果只代表开始读取时的文件。
        active = active | ((task.status == "succeeded") & (task.finished_at >= scan_started_at))
    cleanup = select(task.payload).where(
        task.node_id == node_id, task.type.in_((WIREGUARD_TASKS.delete_config, WIREGUARD_TASKS.apply_config)), active,
    )
    for payload in db.scalars(cleanup):
        if isinstance(payload, dict):
            for field in ("interface_name", "previous_interface_name"):
                if isinstance(payload.get(field), str):
                    reserved.add(payload[field])
    return reserved


def imported_extras(parsed: dict[str, Any]) -> dict[str, Any]:
    """解析器的未知字段只用于保留原始信息，不能变成主控的改名、中间件或脚本指令。"""

    extra = parsed.get("extras")
    return {"imported_fields": extra} if isinstance(extra, dict) and extra else {}


def _single_line(value: str, limit: int) -> bool:
    # 与 wg-quick 渲染器使用相同的换行边界，包括 Unicode 行、段分隔符。
    return len(value) <= limit and not any(
        ord(ch) < 32 or ch in "\x7f\x85\u2028\u2029" or 0xD800 <= ord(ch) <= 0xDFFF for ch in value
    )


def valid_import_path(path: object) -> TypeGuard[str]:
    return isinstance(path, str) and bool(path.strip()) and _single_line(path, 512)


def valid_import_config(value: object) -> TypeGuard[str]:
    if not isinstance(value, str) or "\x00" in value or len(value) > MAX_CONFIG_BYTES:
        return False
    try:
        return len(value.encode("utf-8")) <= MAX_CONFIG_BYTES
    except UnicodeEncodeError:
        return False


def _key(value: object, label: str) -> str | None:
    # 此处直接处理 Agent 的 JSON，不能依赖 Pydantic 已将密钥校验为字符串。
    if value is None:
        return None
    if not isinstance(value, str) or not _single_line(value, 128):
        raise ValueError(f"invalid import candidate {label}")
    return validation._validate_wireguard_key(value, label)


def _endpoint(value: object) -> str | None:
    """保留旧版只有主机的导入，拒绝把显式的坏端口静默转换成缺省端口。"""

    if value is None:
        return None
    # 255 字符的主机后还可以带冒号和 5 位十进制端口。
    if not isinstance(value, str) or not _single_line(value, 261):
        raise ValueError("invalid import candidate endpoint")
    host, port = split_endpoint(value)
    if not host or validation._validate_endpoint_host(host) != host or (value.startswith("[") and ":" not in host):
        raise ValueError("invalid import candidate endpoint host")
    if port is None:
        if value not in (host, f"[{host}]"):
            raise ValueError("invalid import candidate endpoint port")
    else:
        digits = value.rpartition(":")[2]
        if not digits.isascii() or not digits.isdecimal() or not 1 <= port <= 65535:
            raise ValueError("invalid import candidate endpoint port")
    return value


def _warnings(value: object) -> list[str]:
    if not isinstance(value, list) or any(
        not isinstance(item, str) or not _single_line(item, 500) for item in value[:100]
    ):
        raise ValueError("invalid import candidate warnings")
    return validation.redact_wireguard_response_secrets(value[:100])


def _peer(peer: object) -> dict[str, Any]:
    if not isinstance(peer, dict):
        raise ValueError("invalid import candidate peer")
    allowed = peer.get("allowed_ips", [])
    if not isinstance(allowed, list) or len(allowed) > 256 or any(
        not isinstance(item, str) or not _single_line(item, 128) for item in allowed
    ):
        raise ValueError("invalid import candidate allowed_ips")
    keepalive = peer.get("persistent_keepalive")
    if keepalive is not None and (type(keepalive) is not int or not 0 <= keepalive <= 65535):
        raise ValueError("invalid import candidate keepalive")
    return {
        "public_key": _key(peer.get("public_key"), "WireGuard public key"),
        "preshared_key": _key(peer.get("preshared_key"), "WireGuard preshared key"),
        "allowed_ips": validation._validate_cidrs(allowed),
        "endpoint": _endpoint(peer.get("endpoint")),
        "persistent_keepalive": keepalive,
        "extras": peer.get("extras") if isinstance(peer.get("extras"), dict) else {},
        "warnings": _warnings(peer.get("warnings", [])),
    }


def normalize_import_candidate_parsed(value: Any) -> dict[str, Any] | None:
    """验证并限制 Agent 返回的导入候选结构。

    Agent 结果经过 token 鉴权仍属于外部输入；导入接口不能假设其中的
    ``peers``、地址列表或整数始终符合解析器输出，否则一个损坏结果就能
    让候选导入路径抛出 500 或写入不可渲染的数据。
    """

    if not isinstance(value, dict):
        return None
    try:
        if not isinstance(value.get("name"), str):
            return None
        name = validation._validate_linux_interface_name(value["name"])
        raw = value.get("raw_config")
        if name != value["name"] or (raw is not None and not valid_import_config(raw)):
            return None
        private_key = _key(value.get("private_key"), "WireGuard private key")

        def text_list(key: str, max_items: int = 128, max_length: int = 4096) -> list[str]:
            items = value.get(key, [])
            if not isinstance(items, list) or len(items) > max_items:
                raise ValueError(f"invalid import candidate {key}")
            normalized: list[str] = []
            for item in items:
                if not isinstance(item, str) or not _single_line(item, max_length):
                    raise ValueError(f"invalid import candidate {key}")
                normalized.append(item)
            return normalized

        addresses = validation._validate_cidrs(text_list("addresses", max_length=128))
        dns = text_list("dns", max_length=255)
        pre_up = text_list("pre_up")
        post_up = text_list("post_up")
        pre_down = text_list("pre_down")
        post_down = text_list("post_down")

        def optional_int(key: str, minimum: int, maximum: int) -> int | None:
            raw = value.get(key)
            if raw is None:
                return None
            if isinstance(raw, bool) or not isinstance(raw, int) or not minimum <= raw <= maximum:
                raise ValueError(f"invalid import candidate {key}")
            return raw

        listen_port = optional_int("listen_port", 1, 65535)
        mtu = optional_int("mtu", 576, 9000)
        table = value.get("table")
        fwmark = value.get("fwmark")
        if table is not None and (not isinstance(table, str) or not _single_line(table, 64)):
            raise ValueError("invalid import candidate table")
        if fwmark is not None and (not isinstance(fwmark, str) or not _single_line(fwmark, 64)):
            raise ValueError("invalid import candidate fwmark")

        peers_value = value.get("peers", [])
        if not isinstance(peers_value, list) or len(peers_value) > 128:
            raise ValueError("invalid import candidate peers")
        extras = value.get("extras") if isinstance(value.get("extras"), dict) else {}
        return {
            "name": name,
            "private_key": private_key,
            "addresses": addresses,
            "listen_port": listen_port,
            "dns": dns,
            "mtu": mtu,
            "table": table,
            "fwmark": fwmark,
            "pre_up": pre_up,
            "post_up": post_up,
            "pre_down": pre_down,
            "post_down": post_down,
            "extras": extras,
            "warnings": _warnings(value.get("warnings", [])),
            "peers": [_peer(peer) for peer in peers_value],
            "raw_config": raw,
        }
    except (TypeError, ValueError):
        return None


def _candidate(raw: object) -> tuple[str, dict[str, Any]] | None:
    if not isinstance(raw, dict):
        return None
    path = raw.get("path")
    content = raw.get("content")
    if not valid_import_path(path) or not valid_import_config(content):
        return None
    parsed = normalize_import_candidate_parsed(raw.get("parsed"))
    if parsed is None:
        return None
    parsed["raw_config"] = content
    return path, parsed


def merge_import_scan(
    db: Session, node_id: int, result: dict[str, Any], *, scan: models.AgentTask | None = None,
) -> bool:
    """每个路径只处理最后一份有效数据。只有完整扫描可以清理已消失的候选。"""

    raw = result.get("candidates")
    if not isinstance(raw, list):
        return True
    partial = result.get("partial", False) is not False or len(raw) > MAX_SCAN_CANDIDATES
    scanned: dict[str, dict[str, Any]] = {}
    for item in raw[:MAX_SCAN_CANDIDATES]:
        candidate = _candidate(item)
        if candidate is None:
            partial = True
            continue
        path, candidate_data = candidate
        scanned[path] = candidate_data

    ensure_sqlite_transaction(db, immediate=True)
    started_at = None
    if scan is not None:
        # 兼容升级前已经下发的重复任务。晚到的旧扫描不能覆盖新快照或清空候选。
        task = models.AgentTask
        newer = select(task.id).where(
            task.node_id == node_id, task.type == WIREGUARD_TASKS.import_scan,
            task.id > scan.id, task.status == "succeeded",
        ).limit(1)
        if db.scalar(newer) is not None:
            return True
        started_at = scan.started_at or scan.created_at
    names = existing_interface_names(db, node_id, scan_started_at=started_at)
    model = models.ImportCandidate
    current = db.scalars(
        select(model)
        .where(model.node_id == node_id)
        .options(load_only(model.id, model.path, model.interface_name, model.imported))
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    for existing in current:
        parsed = scanned.pop(existing.path, None)
        if existing.imported:
            # 保留已导入接口的快照和归属，只为撤销后再次导入缓存同一文件的新内容。
            if parsed is not None and parsed["name"] == existing.interface_name:
                existing.parsed = parsed
                existing.warnings = parsed["warnings"]
            elif not partial or parsed is not None:
                # 旧记录继续可读，撤销观察时不再发布已消失或名称不一致的候选。
                existing.parsed = {"unavailable": True}
            continue
        if parsed is None:
            if not partial:
                db.delete(existing)
        elif parsed["name"] in names:
            db.delete(existing)
        else:
            existing.interface_name = parsed["name"]
            existing.parsed = parsed
            existing.warnings = parsed["warnings"]

    for path, parsed in scanned.items():
        if parsed["name"] not in names:
            db.add(model(
                node_id=node_id, path=path, interface_name=parsed["name"],
                parsed=parsed, warnings=parsed["warnings"],
            ))
    return partial
