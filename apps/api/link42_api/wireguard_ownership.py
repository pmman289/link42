"""把节点授权限定在建立任务时的配置后端、文件版本或 UCI 归属。"""

from __future__ import annotations

from hashlib import sha256

from fastapi import HTTPException
from link42_common.connection_types import (
    WIREGUARD_FILE_GUARD, WIREGUARD_SAFE_RENAME, WIREGUARD_UCI_GUARD,
)

from . import models
from .connection_state import owns_wireguard_config
from .node_runtime import json_object, node_uses_openwrt_uci, parse_version


def legacy_rename_supported(node: models.Node | None) -> bool:
    """主控 0.6.34 附带的 Agent 0.6.28 能在新配置启动后删除原配置。"""

    if node is None or parse_version(node.agent_version) != (0, 6, 28):
        return False
    capabilities = set(node.agent_capabilities or [])
    return not capabilities.intersection({WIREGUARD_SAFE_RENAME, WIREGUARD_FILE_GUARD, WIREGUARD_UCI_GUARD})


def attach_guard(
    node: models.Node, interface: models.WireGuardInterface, payload: dict, *,
    after_apply: models.AgentTask | None = None,
) -> None:
    """后续任务必须核对前一份成功部署的内容，首次部署必须确认目标空闲。"""

    capabilities = node.agent_capabilities or []
    extras = json_object(interface.extras)
    uci = node_uses_openwrt_uci(node)
    payload["requires_uci_backend"] = uci
    if "deployed_on_uci" in extras and extras["deployed_on_uci"] != uci:
        raise HTTPException(status_code=409, detail="connection backend changed")
    if uci and WIREGUARD_UCI_GUARD in capabilities:
        if (after_apply is not None and "uci_ownership" in after_apply.payload) or extras.get("uci_managed"):
            payload["uci_ownership"] = "managed"
        elif owns_wireguard_config(interface) or extras.get("replacing_import") or after_apply is not None:
            # 基线 Agent 写入的 UCI 节没有新版归属标志。下一次确认部署后改为严格匹配。
            payload["uci_ownership"] = "imported"
        else:
            payload["uci_ownership"] = "absent"
        return
    if extras.get("uci_managed"):
        raise HTTPException(status_code=409, detail="agent no longer supports WireGuard UCI checks")
    if not uci and WIREGUARD_FILE_GUARD in capabilities:
        expected = after_apply.payload.get("config") if after_apply is not None else interface.deployed_config
        payload["expected_config_sha256"] = sha256(expected.encode()).hexdigest() if expected else "absent"
        return
    if extras.get("file_guarded") or (
        extras.get("replacing_import") and not (extras.get("legacy_replacement") and legacy_rename_supported(node))
    ):
        raise HTTPException(status_code=409, detail="agent no longer supports WireGuard file checks")


def guard_error(node: models.Node, payload: dict) -> str | None:
    """同一快照在领取和手工重试时遵守相同的条件，禁止降级。"""

    capabilities = node.agent_capabilities or []
    uci = node_uses_openwrt_uci(node)
    if "requires_uci_backend" in payload and payload["requires_uci_backend"] != uci:
        return "connection backend changed"
    if payload.get("config_identity") and (
        (uci and WIREGUARD_UCI_GUARD in capabilities and "uci_ownership" not in payload)
        or (not uci and WIREGUARD_FILE_GUARD in capabilities and "expected_config_sha256" not in payload)
    ):
        # 从旧节点升级到受保护版本也要重新生成快照，不能默许无条件写入。
        return "WireGuard ownership check is missing"
    if "expected_config_sha256" in payload and (WIREGUARD_FILE_GUARD not in capabilities or uci):
        return "agent no longer supports WireGuard file checks"
    if "uci_ownership" in payload and (WIREGUARD_UCI_GUARD not in capabilities or not uci):
        return "agent no longer supports WireGuard UCI checks"
    if payload.get("rename_with_rollback") is True and WIREGUARD_SAFE_RENAME not in capabilities:
        return "agent no longer supports WireGuard rename rollback"
    if payload.get("legacy_rename_after_apply") is True and not legacy_rename_supported(node):
        return "agent no longer supports legacy WireGuard rename"
    return None
