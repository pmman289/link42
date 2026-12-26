"""WireGuard UCI 归属和重试校验。仅计算受影响接口及其 peer 的摘要。"""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json
from typing import Any

from .openwrt_network import network_sections


def _digest(value: object) -> str:
    return sha256(json.dumps(value, separators=(",", ":")).encode()).hexdigest()


def _snapshot(output: str, name: str) -> tuple[dict[str, str], str | None]:
    """忽略其他接口和回执自身。对匿名或命名 peer 的增加、删除和改动同样敏感。"""

    if "." in name:
        raise ValueError("OpenWrt interface section name must not contain dots")
    sections = network_sections(output)
    affected = {name, *(key for key, values in sections.items() if values.get("") == f"wireguard_{name}")}
    lines = []
    for line in output.splitlines():
        key, equals, _ = line.partition("=")
        if not equals or not key.startswith("network."):
            raise RuntimeError("cannot verify complete OpenWrt network configuration")
        section, _, field = key.removeprefix("network.").partition(".")
        if section in affected and not (section == name and field == "link42_receipt"):
            lines.append(line)
    current = sections.get(name, {})
    return current, _digest(lines) if lines else None


def require_uci_absent(output: str, name: str, active: bool) -> None:
    current, snapshot = _snapshot(output, name)
    if active or current or snapshot is not None:
        raise RuntimeError(f"OpenWrt WireGuard interface or peer already exists: {name}")


@dataclass(frozen=True)
class UciGuard:
    ownership: str
    owner: str
    request: str

    @classmethod
    def from_payload(cls, payload: dict[str, Any]) -> UciGuard:
        ownership = payload["uci_ownership"]
        if not isinstance(ownership, str) or ownership not in {"absent", "managed", "imported"}:
            raise ValueError("invalid OpenWrt WireGuard ownership precondition")
        identity = payload.get("config_identity")
        if identity is not None and (not isinstance(identity, str) or not identity.strip()):
            raise ValueError("invalid WireGuard configuration identity")
        owner = _digest(identity)
        request = _digest((
            owner, ownership, payload["interface_name"], payload.get("previous_interface_name"),
            payload.get("config"), payload.get("enable_on_boot", False),
        ))
        return cls(ownership, owner, request)

    def check(self, output: str, name: str, active: bool, *, cleanup: bool = False) -> bool:
        """缺失的接口只能确认清理完成或首次创建。旧版无标记的配置必须显式指定 imported。"""

        current, snapshot = _snapshot(output, name)
        if not current and not active and snapshot is None and (cleanup or self.ownership == "absent"):
            return False
        if self.ownership == "absent":
            raise RuntimeError(f"OpenWrt WireGuard interface or peer already exists: {name}")
        if current.get("") != "interface" or current.get("proto") != "wireguard":
            raise RuntimeError(f"cannot confirm OpenWrt WireGuard interface ownership: {name}")
        if self.ownership == "managed" and current.get("link42_managed") != "1":
            raise RuntimeError(f"OpenWrt WireGuard interface is not managed by Link42: {name}")
        if self.ownership == "managed" or "link42_owner" in current or "link42_receipt" in current:
            if current.get("link42_owner") != self.owner or current.get("link42_managed") != "1":
                raise RuntimeError(f"OpenWrt WireGuard interface belongs to another configuration: {name}")
            if current.get("link42_receipt", "").partition(".")[2] != snapshot:
                raise RuntimeError(f"OpenWrt WireGuard configuration or peers changed: {name}")
        return True

    def receipt(self, output: str, name: str) -> str:
        current, snapshot = _snapshot(output, name)
        if (
            current.get("") != "interface" or current.get("proto") != "wireguard"
            or current.get("link42_managed") != "1" or current.get("link42_owner") != self.owner
        ):
            raise RuntimeError(f"cannot confirm OpenWrt WireGuard deployment: {name}")
        return f"{self.request}.{snapshot}"

    def matches(self, output: str, name: str) -> bool:
        current = network_sections(output).get(name, {})
        return (
            current.get("link42_owner") == self.owner
            and current.get("link42_receipt") == self.receipt(output, name)
        )
