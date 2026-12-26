from __future__ import annotations

import difflib
from typing import Any

from link42_wireguard import parse_wg_quick, render_wg_quick

from . import models
from .task_identity import config_identity


# 明确清空与旧库中从未保存密钥的空列含义不同。仅后者允许继承部署快照。
CLEARED_SECRET_REF = "cleared"


def _json_object(value: Any) -> dict[str, Any]:
    """把旧库中的异常 JSON 根类型规整为空对象。"""

    return value if isinstance(value, dict) else {}


def interface_to_render_dict(
    interface: models.WireGuardInterface, inherited_private_key: str | None = None,
) -> dict[str, Any]:
    """把数据库模型转换成渲染器需要的字典。

    私钥当前仍在本地数据库中保存，字段名刻意通过 service 层集中转换，
    后续替换为文件/Vault/KMS 时可以减少影响面。
    """

    return {
        "private_key": interface.private_key_value or inherited_private_key,
        "tunnel_ips": interface.tunnel_ips,
        "listen_port": interface.listen_port,
        "dns": interface.dns,
        "mtu": interface.mtu,
        "table_name": interface.table_name,
        "fwmark": interface.fwmark,
        "pre_up": interface.pre_up,
        "post_up": interface.post_up,
        "pre_down": interface.pre_down,
        "post_down": interface.post_down,
        "custom_config": _json_object(interface.extras).get("custom_config"),
    }


def peer_to_render_dict(
    peer: models.WireGuardPeer, inherited_preshared_key: str | None = None,
) -> dict[str, Any]:
    """把 peer 模型转换成渲染器需要的字典。"""

    return {
        "name": peer.name,
        "public_key": peer.public_key,
        "preshared_key": peer.preshared_key_value or inherited_preshared_key,
        "endpoint_host": peer.endpoint_host,
        "endpoint_port": peer.endpoint_port,
        "allowed_ips": peer.allowed_ips,
        "persistent_keepalive": peer.persistent_keepalive,
        "custom_config": _json_object(peer.extras).get("custom_config"),
    }


def render_interface_config(interface: models.WireGuardInterface) -> str:
    """渲染某条点对点链路当前启用对端后的完整 wg-quick 配置。"""

    private_key, preshared_keys = inherited_secrets(interface)
    return render_wg_quick(
        interface_to_render_dict(interface, private_key),
        [
            peer_to_render_dict(peer, preshared_keys.get(peer.public_key))
            for peer in interface.peers if peer.enabled
        ],
    )


def inherited_secrets(interface: models.WireGuardInterface) -> tuple[str | None, dict[str, str]]:
    """从已部署配置继承导入密钥，避免脱敏扫描后重渲染时丢失密钥。"""

    inherit_private = not interface.private_key_value and interface.private_key_ref != CLEARED_SECRET_REF
    missing_keys = {
        peer.public_key for peer in interface.peers
        if peer.enabled and not peer.preshared_key_value and peer.preshared_key_ref != CLEARED_SECRET_REF
    }
    if not interface.deployed_config or not (inherit_private or missing_keys):
        return None, {}

    parsed = parse_wg_quick(interface.deployed_config, name=interface.name)
    preshared_keys = {
        peer.public_key: peer.preshared_key
        for peer in parsed.peers
        if peer.public_key and peer.public_key in missing_keys and peer.preshared_key
    }
    return parsed.private_key if inherit_private else None, preshared_keys


def build_apply_plan(interface: models.WireGuardInterface) -> dict[str, Any]:
    """生成部署计划 payload。

    payload 会进入 AgentTask，因此只放 Agent 执行必需的信息。
    """

    payload = build_apply_payload_from_config(interface, render_interface_config(interface))
    payload["managed"] = interface.managed
    return payload


def count_enabled_peers(interface: models.WireGuardInterface) -> int:
    """统计当前链路配置中启用的对端数量。"""

    return len([peer for peer in interface.peers if peer.enabled])


def build_apply_payload_from_config(interface: models.WireGuardInterface, config: str) -> dict[str, Any]:
    """使用指定配置文本生成部署 payload，避免预览阶段提前修改数据库状态。"""

    payload = {
        "interface_id": interface.id,
        "node_id": interface.node_id,
        "interface_name": interface.name,
        "config": config,
        "managed": True,
        "import_path": interface.import_path,
    }
    previous_interface_name = _json_object(interface.extras).get("previous_interface_name")
    if previous_interface_name and previous_interface_name != interface.name:
        payload["previous_interface_name"] = previous_interface_name
    return payload


def build_diff(old_config: str, new_config: str, fromfile: str = "current", tofile: str = "link42") -> str:
    """生成统一 diff 文本，供前端确认页展示。"""

    lines = difflib.unified_diff(
        old_config.splitlines(keepends=True),
        new_config.splitlines(keepends=True),
        fromfile=fromfile,
        tofile=tofile,
    )
    # difflib 不会替末行补换行。保留差异的物理行边界，避免原文和新版密钥拼在一起。
    return "".join(line if line.endswith("\n") else line + "\n" for line in lines)


def build_interface_rename_diff(interface: models.WireGuardInterface) -> str:
    """生成接口名变更 diff，让无配置文本变化的改名也能被确认部署。"""

    previous_interface_name = str(_json_object(interface.extras).get("previous_interface_name") or "").strip()
    if not previous_interface_name or previous_interface_name == interface.name:
        return ""
    old_metadata = f"InterfaceName = {previous_interface_name}\n"
    new_metadata = f"InterfaceName = {interface.name}\n"
    return build_diff(
        old_metadata,
        new_metadata,
        fromfile=f"{previous_interface_name}.metadata",
        tofile=f"{interface.name}.metadata",
    )


def deployment_preview(
    interface: models.WireGuardInterface, *, takeover: bool = False,
) -> tuple[dict[str, Any], str]:
    """让差异预览、确认校验和实际下发使用同一次渲染产生的快照。"""

    config = render_interface_config(interface)
    payload = build_apply_payload_from_config(interface, config)
    payload["config_identity"] = config_identity(interface)
    diff = build_diff(
        interface.deployed_config or "",
        config,
        fromfile=f"{interface.name}.{'imported' if takeover else 'current'}",
        tofile=f"{interface.name}.link42",
    )
    rename_diff = build_interface_rename_diff(interface)
    return payload, "\n".join(part for part in (diff, rename_diff) if part)


def split_endpoint(endpoint: str | None) -> tuple[str | None, int | None]:
    """拆分 Endpoint 字段，兼容只有 host 没有端口的导入配置。"""

    if not endpoint:
        return None, None
    if endpoint.startswith("[") and "]:" in endpoint:
        host, port_text = endpoint[1:].rsplit("]:", 1)
        try:
            return host, int(port_text)
        except ValueError:
            return host, None
    if endpoint.startswith("[") and endpoint.endswith("]"):
        return endpoint[1:-1], None
    # An unbracketed IPv6 literal contains several colons and has no
    # unambiguous port separator.  Preserve it as the host instead of
    # treating the final hextet as a port.
    if endpoint.count(":") > 1:
        return endpoint, None
    if ":" not in endpoint:
        return endpoint, None
    host, port_text = endpoint.rsplit(":", 1)
    try:
        return host, int(port_text)
    except ValueError:
        return host, None
