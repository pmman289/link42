"""WireGuard 扫描候选的规范化、批量合并和重新导入。"""
from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, load_only

from . import models
from .schemas import validation
from .wireguard_service import split_endpoint

MAX_CONFIG_BYTES = 512 * 1024
MAX_SCAN_CANDIDATES = 1000


def mark_import_candidate_available_for_interface(
    db: Session,
    interface: models.WireGuardInterface,
) -> bool:
    """删除导入配置时释放原扫描候选，允许用户再次导入同一 wg-quick 文件。"""

    if interface.source != "imported" or not interface.import_path:
        return False
    candidate = db.scalar(
        select(models.ImportCandidate).where(
            models.ImportCandidate.node_id == interface.node_id,
            models.ImportCandidate.path == interface.import_path,
            models.ImportCandidate.imported.is_(True),
        )
    )
    if candidate is None:
        return False
    candidate.imported = False
    return True


def existing_interface_names(db: Session, node_id: int) -> set[str]:
    """同一节点上的各协议设备共用接口名。"""

    names = select(models.WireGuardInterface.name).where(models.WireGuardInterface.node_id == node_id)
    endpoints = select(models.ConnectionEndpoint.interface_name).where(models.ConnectionEndpoint.node_id == node_id)
    return set(db.scalars(names.union(endpoints)))


def imported_extras(parsed: dict[str, Any]) -> dict[str, Any]:
    """解析器的未知字段只用于保留原始信息，不能变成主控的改名、中间件或脚本指令。"""

    extra = parsed.get("extras")
    return {"imported_fields": extra} if isinstance(extra, dict) and extra else {}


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
        if raw is not None and (not isinstance(raw, str) or len(raw.encode("utf-8")) > MAX_CONFIG_BYTES):
            return None
        private_key = value.get("private_key")
        if private_key is not None:
            private_key = validation._validate_wireguard_key(private_key, "WireGuard private key")

        def text_list(key: str, max_items: int = 128, max_length: int = 4096) -> list[str]:
            items = value.get(key, [])
            if not isinstance(items, list) or len(items) > max_items:
                raise ValueError(f"invalid import candidate {key}")
            normalized: list[str] = []
            for item in items:
                if not isinstance(item, str) or len(item) > max_length or any(ord(char) < 0x20 or ord(char) == 0x7F for char in item):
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
        if table is not None and (not isinstance(table, str) or len(table) > 64 or any(ord(char) < 0x20 or ord(char) == 0x7F for char in table)):
            raise ValueError("invalid import candidate table")
        if fwmark is not None and (not isinstance(fwmark, str) or len(fwmark) > 64 or any(ord(char) < 0x20 or ord(char) == 0x7F for char in fwmark)):
            raise ValueError("invalid import candidate fwmark")

        peers_value = value.get("peers", [])
        if not isinstance(peers_value, list) or len(peers_value) > 128:
            raise ValueError("invalid import candidate peers")
        peers: list[dict[str, Any]] = []
        for peer in peers_value:
            if not isinstance(peer, dict):
                raise ValueError("invalid import candidate peer")
            public_key = peer.get("public_key")
            if public_key is not None:
                public_key = validation._validate_wireguard_key(public_key, "WireGuard public key")
            preshared_key = peer.get("preshared_key")
            if preshared_key is not None:
                preshared_key = validation._validate_wireguard_key(preshared_key, "WireGuard preshared key")
            allowed_ips_value = peer.get("allowed_ips", [])
            if not isinstance(allowed_ips_value, list) or len(allowed_ips_value) > 256:
                raise ValueError("invalid import candidate allowed_ips")
            if any(not isinstance(item, str) for item in allowed_ips_value):
                raise ValueError("invalid import candidate allowed_ips")
            allowed_ips = validation._validate_cidrs(allowed_ips_value)
            endpoint = peer.get("endpoint")
            if endpoint is not None:
                if not isinstance(endpoint, str) or len(endpoint) > 255 or any(ord(char) < 0x20 or ord(char) == 0x7F for char in endpoint):
                    raise ValueError("invalid import candidate endpoint")
                host, port = split_endpoint(endpoint)
                if host is not None:
                    validation._validate_endpoint_host(host)
                if port is not None and not 1 <= port <= 65535:
                    raise ValueError("invalid import candidate endpoint port")
            keepalive = peer.get("persistent_keepalive")
            if keepalive is not None and (isinstance(keepalive, bool) or not isinstance(keepalive, int) or not 0 <= keepalive <= 65535):
                raise ValueError("invalid import candidate keepalive")
            peer_warnings = peer.get("warnings", [])
            if not isinstance(peer_warnings, list) or any(not isinstance(item, str) or len(item) > 500 for item in peer_warnings[:100]):
                raise ValueError("invalid import candidate warnings")
            peers.append({
                "public_key": public_key,
                "preshared_key": preshared_key,
                "allowed_ips": allowed_ips,
                "endpoint": endpoint,
                "persistent_keepalive": keepalive,
                "extras": peer.get("extras") if isinstance(peer.get("extras"), dict) else {},
                "warnings": peer_warnings[:100],
            })
        warnings = value.get("warnings", [])
        if not isinstance(warnings, list) or any(not isinstance(item, str) or len(item) > 500 for item in warnings[:100]):
            raise ValueError("invalid import candidate warnings")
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
            "warnings": warnings[:100],
            "peers": peers,
        }
    except (TypeError, ValueError):
        return None


def _candidate(raw: object) -> tuple[str, dict[str, Any]] | None:
    if not isinstance(raw, dict):
        return None
    path = raw.get("path")
    content = raw.get("content")
    if (
        not isinstance(path, str) or not path.strip() or len(path) > 512
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in path)
        or not isinstance(content, str) or len(content.encode("utf-8")) > MAX_CONFIG_BYTES
    ):
        return None
    parsed = normalize_import_candidate_parsed(raw.get("parsed"))
    if parsed is None:
        return None
    parsed["raw_config"] = content
    return path, parsed


def merge_import_scan(db: Session, node_id: int, result: dict[str, Any]) -> bool:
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

    names = existing_interface_names(db, node_id)
    model = models.ImportCandidate
    current = db.scalars(
        select(model)
        .where(model.node_id == node_id)
        .options(load_only(model.id, model.path, model.imported))
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    for existing in current:
        parsed = scanned.pop(existing.path, None)
        if existing.imported:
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
