from __future__ import annotations

import shutil
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, Callable, Optional, Tuple

from link42_wireguard import parse_wg_quick
from .commands import interface_is_absent, require_cleanup_success
from .openwrt_network import (
    OPENWRT_NETWORK_CONFIG,
    OPENWRT_NETWORK_CONFIG_MAX_BYTES as OPENWRT_NETWORK_CONFIG_MAX_BYTES,
    NetworkTransition,
    command_summary,
    network_sections,
    protect_network_file,
    read_network,
    require_clean_network,
    uci_changes,
)
from .validation import atomic_write_text, managed_child_path, validate_interface_name
from .wireguard_uci import UciGuard, require_uci_absent


CommandRunner = Callable[[list[str], bool], dict[str, Any]]

SYSTEMD_ENABLED_STATES = {"enabled", "enabled-runtime", "linked", "linked-runtime", "alias"}
OPENRC_RUNLEVEL = "default"
OPENRC_INIT_DIR = Path("/etc/init.d")
OPENWRT_WIREGUARD_PROTO = "/lib/netifd/proto/wireguard.sh"


class ServiceManager(ABC):
    """通过宿主机 init 系统管理 wg-quick 生命周期的抽象接口。"""

    name: str

    @abstractmethod
    def state(self, interface_name: str) -> dict[str, Any]:
        """返回适合写入任务结果的稳定服务状态结构。"""

    @abstractmethod
    def enable(self, interface_name: str) -> dict[str, Any]:
        """设置指定 wg-quick 接口开机自启。"""

    @abstractmethod
    def restart(self, interface_name: str) -> dict[str, Any]:
        """重启或重新创建指定 WireGuard 接口。"""

    @abstractmethod
    def start(self, interface_name: str) -> dict[str, Any]:
        """启动指定 WireGuard 接口。"""

    @abstractmethod
    def stop(self, interface_name: str) -> dict[str, Any]:
        """停止指定 WireGuard 接口。"""


class SystemdServiceManager(ServiceManager):
    """使用 systemd 管理 wg-quick@.service 的后端。"""

    name = "systemd"

    def __init__(self, run_command: CommandRunner):
        """保存命令执行器，便于测试中替换系统命令。"""

        self.run_command = run_command

    def unit(self, interface_name: str) -> str:
        """根据接口名生成 systemd unit 名称。"""

        return f"wg-quick@{interface_name}.service"

    def state(self, interface_name: str) -> dict[str, Any]:
        """读取 systemd active/enabled 状态并归一化为任务结果。"""

        unit = self.unit(interface_name)
        active_result = self.run_command(["systemctl", "is-active", unit], True)
        enabled_result = self.run_command(["systemctl", "is-enabled", unit], True)
        active_state = active_result["stdout"].strip()
        enabled_state = enabled_result["stdout"].strip()
        managed = active_state == "active" or enabled_state in SYSTEMD_ENABLED_STATES
        return {
            "manager": self.name,
            "unit": unit,
            "managed": managed,
            "active_state": active_state or "unknown",
            "enabled_state": enabled_state or "unknown",
            "active": active_result,
            "enabled": enabled_result,
        }

    def enable(self, interface_name: str) -> dict[str, Any]:
        """通过 systemctl enable 设置接口开机自启。"""

        return self.run_command(["systemctl", "enable", self.unit(interface_name)], False)

    def restart(self, interface_name: str) -> dict[str, Any]:
        """通过 systemctl restart 重启接口服务。"""

        return self.run_command(["systemctl", "restart", self.unit(interface_name)], False)

    def start(self, interface_name: str) -> dict[str, Any]:
        """通过 systemctl start 启动接口服务。"""

        return self.run_command(["systemctl", "start", self.unit(interface_name)], False)

    def stop(self, interface_name: str) -> dict[str, Any]:
        """通过 systemctl stop 停止接口服务。"""

        return self.run_command(["systemctl", "stop", self.unit(interface_name)], False)


class OpenRCServiceManager(ServiceManager):
    """使用 OpenRC 管理 wg-quick 或 Link42 兼容 init 脚本的后端。"""

    name = "openrc"

    def __init__(self, run_command: CommandRunner):
        """保存命令执行器，便于测试中替换系统命令。"""

        self.run_command = run_command

    def unit_candidates(self, interface_name: str) -> list[str]:
        """返回 OpenRC 上可能存在的 wg-quick 服务名候选。"""

        return [f"wg-quick@{interface_name}", f"wg-quick.{interface_name}", f"link42-wg-quick.{interface_name}"]

    def unit(self, interface_name: str) -> str:
        """选择当前系统上最合适的 OpenRC 服务名。"""

        for candidate in self.unit_candidates(interface_name):
            result = self.run_command(["rc-service", "--exists", candidate], True)
            if result["returncode"] == 0:
                return candidate
        if (OPENRC_INIT_DIR / "wg-quick").exists():
            return f"wg-quick.{interface_name}"
        return f"link42-wg-quick.{interface_name}"

    def ensure_link42_unit(self, interface_name: str) -> str:
        """确保 OpenRC 上存在可操作的 Link42 兼容服务脚本。"""

        unit = self.unit(interface_name)
        if unit.startswith("wg-quick."):
            path = OPENRC_INIT_DIR / unit
            target = OPENRC_INIT_DIR / "wg-quick"
            if path.is_symlink():
                if path.resolve(strict=False) != target.resolve(strict=False):
                    raise ValueError("OpenRC wg-quick service link points outside the standard script")
            elif not path.exists():
                path.symlink_to(target)
            return unit
        if not unit.startswith("link42-wg-quick."):
            return unit
        path = OPENRC_INIT_DIR / unit
        if path.is_symlink():
            raise ValueError("Link42 OpenRC service path must not be a symbolic link")
        if not path.exists():
            atomic_write_text(path,
                f"""#!/sbin/openrc-run
name="Link42 WireGuard {interface_name}"
description="Link42 managed WireGuard interface {interface_name}"

depend() {{
  need net
  after firewall
}}

start() {{
  ebegin "Starting WireGuard {interface_name}"
  wg-quick up {interface_name}
  eend $?
}}

stop() {{
  ebegin "Stopping WireGuard {interface_name}"
  wg-quick down {interface_name}
  eend $?
}}

status() {{
  wg show {interface_name} >/dev/null 2>&1
}}
""",
                mode=0o755,
            )
        return unit

    def state(self, interface_name: str) -> dict[str, Any]:
        """读取 OpenRC 服务运行和开机自启状态。"""

        unit = self.unit(interface_name)
        active_result = self.run_command(["rc-service", unit, "status"], True)
        enabled_result = self.run_command(["rc-update", "show", OPENRC_RUNLEVEL], True)
        active_state = "active" if active_result["returncode"] == 0 else "inactive"
        enabled = enabled_result["returncode"] == 0 and any(
            line.split("|", 1)[0].strip() == unit for line in enabled_result["stdout"].splitlines()
        )
        enabled_state = "enabled" if enabled else "disabled"
        return {
            "manager": self.name,
            "unit": unit,
            "managed": active_state == "active" or enabled,
            "active_state": active_state,
            "enabled_state": enabled_state,
            "active": active_result,
            "enabled": enabled_result,
        }

    def enable(self, interface_name: str) -> dict[str, Any]:
        """把接口服务加入 OpenRC 默认 runlevel。"""

        return self.run_command(["rc-update", "add", self.ensure_link42_unit(interface_name), OPENRC_RUNLEVEL], False)

    def restart(self, interface_name: str) -> dict[str, Any]:
        """通过 rc-service restart 重启接口服务。"""

        return self.run_command(["rc-service", self.ensure_link42_unit(interface_name), "restart"], False)

    def start(self, interface_name: str) -> dict[str, Any]:
        """通过 rc-service start 启动接口服务。"""

        return self.run_command(["rc-service", self.ensure_link42_unit(interface_name), "start"], False)

    def stop(self, interface_name: str) -> dict[str, Any]:
        """通过 rc-service stop 停止接口服务。"""

        return self.run_command(["rc-service", self.unit(interface_name), "stop"], False)


class DirectWgQuickManager(ServiceManager):
    """没有可用 init 系统时直接调用 wg-quick 的兜底后端。"""

    name = "direct"

    def __init__(self, run_command: CommandRunner, config_dir: Path | None = None):
        """默认按接口名调用。自定义目录必须使用受管配置文件的绝对路径。"""

        self.run_command = run_command
        self.config_dir = config_dir

    def _config_argument(self, interface_name: str) -> str:
        name = validate_interface_name(interface_name)
        if self.config_dir is None:
            return name
        return str(managed_child_path(self.config_dir, f"{name}.conf").absolute())

    def state(self, interface_name: str) -> dict[str, Any]:
        """返回 direct 模式下无法持久管理服务的状态。"""

        return {
            "manager": self.name,
            "unit": None,
            "managed": False,
            "active_state": "unknown",
            "enabled_state": "unsupported",
        }

    def enable(self, interface_name: str) -> dict[str, Any]:
        """direct 模式不支持开机自启，返回失败结构给调用方。"""

        return {
            "command": [],
            "returncode": 1,
            "stdout": "",
            "stderr": "boot enable is unsupported without an init service manager",
        }

    def restart(self, interface_name: str) -> dict[str, Any]:
        """直接执行 wg-quick down/up 重建接口。"""

        return {"down": self.stop(interface_name), "up": self.start(interface_name)}

    def start(self, interface_name: str) -> dict[str, Any]:
        """直接执行 wg-quick up 启动接口。"""

        return self.run_command(["wg-quick", "up", self._config_argument(interface_name)], False)

    def stop(self, interface_name: str) -> dict[str, Any]:
        """直接执行 wg-quick down 停止接口。"""

        return self.run_command(["wg-quick", "down", self._config_argument(interface_name)], True)


class OpenWrtUciManager(ServiceManager):
    """使用 OpenWrt UCI/network 管理 WireGuard 接口的后端。"""

    name = "openwrt-uci"

    def __init__(self, run_command: CommandRunner):
        """保存命令执行器，便于测试中替换 uci/ifup 命令。"""

        self.run_command = run_command

    def state(self, interface_name: str) -> dict[str, Any]:
        """读取 OpenWrt 上接口运行状态和 UCI 配置状态。"""

        interface_name = validate_interface_name(interface_name)
        if "." in interface_name:
            raise ValueError("OpenWrt interface section name must not contain dots")
        active_result = self.run_command(["wg", "show", interface_name], True)
        config_result = self.run_command(["uci", "-q", "show", f"network.{interface_name}.proto"], True)
        managed = (
            config_result["returncode"] == 0 and not config_result.get("truncated")
            and network_sections(config_result["stdout"]).get(interface_name, {}).get("proto") == "wireguard"
        )
        return {
            "manager": self.name,
            "unit": f"network.{interface_name}",
            "managed": managed,
            "active_state": "active" if active_result["returncode"] == 0 else "inactive",
            "enabled_state": "enabled" if managed else "disabled",
            "active": active_result,
            "enabled": config_result,
        }

    def enable(self, interface_name: str) -> dict[str, Any]:
        """OpenWrt 接口由已提交 UCI 配置实现自启。"""

        return {
            "command": [],
            "returncode": 0,
            "stdout": "",
            "stderr": "",
            "message": "OpenWrt network interfaces are enabled through committed UCI network config",
        }

    def restart(self, interface_name: str) -> dict[str, Any]:
        """通过 ifdown/ifup 重启 OpenWrt 网络接口。"""

        down = self.run_command(["ifdown", interface_name], True)
        require_cleanup_success(down)
        return {"down": down, "up": self.run_command(["ifup", interface_name], False)}

    def start(self, interface_name: str) -> dict[str, Any]:
        """通过 ifup 启动 OpenWrt 网络接口。"""

        return self.run_command(["ifup", interface_name], False)

    def stop(self, interface_name: str) -> dict[str, Any]:
        """通过 ifdown 停止 OpenWrt 网络接口。"""

        return self.run_command(["ifdown", interface_name], True)

    def _capture(self, transition: NetworkTransition, names: list[str]) -> str:
        """netifd 和内核必须对接口存在性给出一致结论，避免接管 netifd 外的设备。"""

        require_clean_network(self.run_command, "uci")
        transition.capture(names)
        self._check_devices(transition.before)
        return read_network(self.run_command, "uci")

    def _check_devices(self, expected: dict[str, bool]) -> None:
        for name, active in expected.items():
            result = self.run_command(["wg", "show", name], True)
            present = result["returncode"] == 0
            if (not present and not interface_is_absent(result)) or present != active:
                raise RuntimeError(f"cannot confirm OpenWrt WireGuard interface state: {name}")

    def check_ownership(
        self, name: str, guard: UciGuard, *, active: bool, cleanup: bool, wait: bool = False,
    ) -> None:
        transition = NetworkTransition(self.run_command, "uci", "ifup", "ifdown")
        if wait:
            transition.verify({name: active})
        output = self._capture(transition, [name])
        if transition.before[name] != active:
            raise RuntimeError(f"OpenWrt WireGuard interface state changed: {name}")
        if not guard.check(output, name, active, cleanup=cleanup) and not cleanup:
            raise RuntimeError(f"missing OpenWrt WireGuard configuration: {name}")

    def apply_config(
        self, interface_name: str, config_text: str, enable_on_boot: bool = False, *, previous_name: str | None = None,
        guard: UciGuard | None = None,
    ) -> dict[str, Any]:
        """把 wg-quick 配置转换为 OpenWrt UCI network 配置并重启接口。"""

        parsed = parse_wg_quick(config_text, name=interface_name)
        if not parsed.private_key:
            raise ValueError("OpenWrt UCI deployment requires Interface.PrivateKey")
        if any(not peer.public_key for peer in parsed.peers):
            raise ValueError("OpenWrt UCI deployment requires every Peer.PublicKey")

        transition = NetworkTransition(self.run_command, "uci", "ifup", "ifdown")
        cleanup: dict[str, Any] = {}
        names = [previous_name, interface_name] if previous_name else [interface_name]
        before = None
        if guard:
            before = self._capture(transition, names)
            active = transition.before[interface_name]
            cleanup["uci_guard_verified"] = True
            if (previous_name or guard.ownership != "managed") and guard.matches(before, interface_name):
                if not active:
                    raise RuntimeError("cannot confirm previous OpenWrt deployment; check interface status before retrying")
                if previous_name:
                    require_uci_absent(before, previous_name, transition.before[previous_name])
                    cleanup["rename_cleanup"] = {
                        "confirmed": True, "previous_interface_name": previous_name, "delete_config": {"changed": False},
                    }
                return {
                    "changed": False, "manager": self.name, "config_backend": "uci", "runtime_status": "running",
                    "enable_on_boot": enable_on_boot, **cleanup,
                }
            if previous_name:
                require_uci_absent(before, interface_name, active)
                if not guard.check(before, previous_name, transition.before[previous_name]):
                    raise RuntimeError("missing previous OpenWrt WireGuard interface")
            else:
                guard.check(before, interface_name, active)
        with protect_network_file(OPENWRT_NETWORK_CONFIG, transition), uci_changes(
            self.run_command, "uci", transition=transition,
        ):
            if before is None:
                transition.capture(names)
            elif read_network(self.run_command, "uci") != before:
                raise RuntimeError("OpenWrt network configuration changed during deployment")
            commands: list[dict[str, Any]] = []
            expected = {interface_name: True}
            if previous_name:
                sections = network_sections(before if before is not None else read_network(self.run_command, "uci"))
                old = sections.get(previous_name)
                current = sections.get(interface_name)
                if old is None and transition.before[previous_name]:
                    raise RuntimeError("cannot confirm OpenWrt WireGuard interface ownership")
                if current is not None and (old is not None or current.get("link42_managed") != "1"):
                    raise RuntimeError("WireGuard rename target already exists")
                if current is None and transition.before[interface_name]:
                    raise RuntimeError("WireGuard rename target is already running")
                commands.extend(self._delete_existing_config(previous_name, before))
                expected[previous_name] = False
                cleanup["rename_cleanup"] = {
                    "confirmed": True, "previous_interface_name": previous_name,
                    "delete_config": {"changed": old is not None},
                }
            commands.extend(self._write_interface(interface_name, parsed, guard, before))
            if guard:
                transition.remember_commit(OPENWRT_NETWORK_CONFIG)
            transition.touched = True
            if previous_name and transition.before[previous_name]:
                require_cleanup_success(self.stop(previous_name))
            if guard and not transition.before[interface_name]:
                restart_result = {"up": self.start(interface_name)}
            else:
                restart_result = self.restart(interface_name)
            transition.verify(expected)
            if guard:
                self._check_devices(expected)
                after = read_network(self.run_command, "uci")
                if not guard.matches(after, interface_name):
                    raise RuntimeError("OpenWrt WireGuard configuration changed during activation")
                if previous_name:
                    require_uci_absent(after, previous_name, False)
        return {
            "changed": True,
            "manager": self.name,
            "config_backend": "uci",
            "enable_on_boot": enable_on_boot,
            "warnings": parsed.warnings + [warning for peer in parsed.peers for warning in peer.warnings],
            **command_summary(commands),
            **cleanup,
            "restart": restart_result,
        }

    def _write_interface(
        self, interface_name: str, parsed, guard: UciGuard | None, before: str | None,
    ) -> list[dict[str, Any]]:
        """替换接口及其 peer，所有修改由调用方在同一个 UCI 操作中保护。"""

        def run_uci(command: list[str]) -> dict[str, Any]:
            return self.run_command(command, False)

        commands: list[dict[str, Any]] = []
        commands.extend(self._delete_existing_config(interface_name, before))
        commands.append(run_uci(["uci", "set", f"network.{interface_name}=interface"]))
        commands.append(run_uci(["uci", "set", f"network.{interface_name}.proto=wireguard"]))
        commands.append(run_uci(["uci", "set", f"network.{interface_name}.link42_managed=1"]))
        if guard:
            commands.append(run_uci(["uci", "set", f"network.{interface_name}.link42_owner={guard.owner}"]))
        commands.append(run_uci(["uci", "set", f"network.{interface_name}.private_key={parsed.private_key}"]))
        for address in parsed.addresses:
            commands.append(run_uci(["uci", "add_list", f"network.{interface_name}.addresses={address}"]))
        if parsed.listen_port is not None:
            commands.append(run_uci(["uci", "set", f"network.{interface_name}.listen_port={parsed.listen_port}"]))
        if parsed.mtu is not None:
            commands.append(run_uci(["uci", "set", f"network.{interface_name}.mtu={parsed.mtu}"]))
        if parsed.fwmark:
            commands.append(run_uci(["uci", "set", f"network.{interface_name}.fwmark={parsed.fwmark}"]))

        route_allowed_ips = "0" if (parsed.table or "").lower() == "off" else "1"
        for peer in parsed.peers:
            add_result = run_uci(["uci", "add", "network", f"wireguard_{interface_name}"])
            commands.append(add_result)
            section = add_result["stdout"].strip() or f"@wireguard_{interface_name}[-1]"
            commands.append(run_uci(["uci", "set", f"network.{section}.public_key={peer.public_key}"]))
            if peer.preshared_key:
                commands.append(run_uci(["uci", "set", f"network.{section}.preshared_key={peer.preshared_key}"]))
            for allowed_ip in peer.allowed_ips:
                commands.append(run_uci(["uci", "add_list", f"network.{section}.allowed_ips={allowed_ip}"]))
            commands.append(run_uci(["uci", "set", f"network.{section}.route_allowed_ips={route_allowed_ips}"]))
            endpoint_host, endpoint_port = _split_endpoint(peer.endpoint)
            if endpoint_host:
                commands.append(run_uci(["uci", "set", f"network.{section}.endpoint_host={endpoint_host}"]))
            if endpoint_port:
                commands.append(run_uci(["uci", "set", f"network.{section}.endpoint_port={endpoint_port}"]))
            if peer.persistent_keepalive is not None:
                commands.append(
                    run_uci(["uci", "set", f"network.{section}.persistent_keepalive={peer.persistent_keepalive}"])
                )

        if guard:
            # uci show 包含已暂存的值。把摘要和配置放在同一次 commit 中，失败时一起回退。
            staged = read_network(self.run_command, "uci")
            if len(_wireguard_peer_sections(staged, interface_name)) != len(parsed.peers):
                raise RuntimeError("OpenWrt WireGuard peers changed during deployment")
            receipt = guard.receipt(staged, interface_name)
            commands.append(run_uci(["uci", "set", f"network.{interface_name}.link42_receipt={receipt}"]))
        commands.append(run_uci(["uci", "commit", "network"]))
        return commands

    def delete_config(self, interface_name: str, *, guard: UciGuard | None = None) -> dict[str, Any]:
        """删除指定接口及其 peer 的 OpenWrt UCI 配置。"""

        before = None
        transition = None
        verified = {}
        if guard:
            transition = NetworkTransition(self.run_command, "uci", "ifup", "ifdown")
            before = self._capture(transition, [interface_name])
            if transition.before[interface_name]:
                raise RuntimeError("OpenWrt WireGuard interface must be stopped before deleting config")
            verified["uci_guard_verified"] = True
            if not guard.check(before, interface_name, False, cleanup=True):
                return {"changed": False, "manager": self.name, **verified, **command_summary([])}
        with protect_network_file(OPENWRT_NETWORK_CONFIG, transition), uci_changes(
            self.run_command, "uci", transition=transition,
        ):
            if before is not None and read_network(self.run_command, "uci") != before:
                raise RuntimeError("OpenWrt network configuration changed before cleanup")
            commands = self._delete_existing_config(interface_name, before)
            if commands:
                commands.append(self.run_command(["uci", "commit", "network"], False))
            if transition is not None:
                transition.remember_commit(OPENWRT_NETWORK_CONFIG)
                require_uci_absent(read_network(self.run_command, "uci"), interface_name, False)
        return {"changed": bool(commands), "manager": self.name, **verified, **command_summary(commands)}

    def _delete_existing_config(self, interface_name: str, output: str | None = None) -> list[dict[str, Any]]:
        """仅清理确认存在的 WireGuard 配置，保护同名的 LAN、WAN 和其他协议。"""

        if "." in interface_name:
            raise ValueError("OpenWrt interface section name must not contain dots")
        if output is None:
            output = read_network(self.run_command, "uci")
        current = network_sections(output).get(interface_name)
        if current is not None and current.get("proto") != "wireguard":
            raise RuntimeError("OpenWrt network section does not belong to WireGuard")
        sections = _wireguard_peer_sections(output, interface_name)
        if current is None and sections:
            raise RuntimeError(f"cannot confirm ownership of orphaned OpenWrt WireGuard peers: {interface_name}")
        if current is not None:
            sections.append(interface_name)
        return [self.run_command(["uci", "-q", "delete", f"network.{section}"], False) for section in sections]


class UnsupportedServiceManager(ServiceManager):
    """系统缺少可用 WireGuard 管理工具时返回明确错误的后端。"""

    name = "unsupported"

    def state(self, interface_name: str) -> dict[str, Any]:
        """返回无法管理 WireGuard 的诊断状态。"""

        return {
            "manager": self.name,
            "unit": None,
            "managed": False,
            "active_state": "unknown",
            "enabled_state": "unsupported",
            "message": "no supported wg-quick, systemd, OpenRC, or OpenWrt UCI backend was detected",
        }

    def enable(self, interface_name: str) -> dict[str, Any]:
        """在不支持的系统上拒绝设置开机自启。"""

        raise RuntimeError("boot enable is unsupported on this host")

    def restart(self, interface_name: str) -> dict[str, Any]:
        """在不支持的系统上拒绝重启接口。"""

        raise RuntimeError("WireGuard service management is unsupported on this host")

    def start(self, interface_name: str) -> dict[str, Any]:
        """在不支持的系统上拒绝启动接口。"""

        raise RuntimeError("WireGuard service management is unsupported on this host")

    def stop(self, interface_name: str) -> dict[str, Any]:
        """在不支持的系统上拒绝停止接口。"""

        raise RuntimeError("WireGuard service management is unsupported on this host")


def _split_endpoint(endpoint: Optional[str]) -> Tuple[Optional[str], Optional[int]]:
    """拆分 OpenWrt UCI 需要的 endpoint host 和 port。"""

    if not endpoint:
        return None, None
    if endpoint.startswith("[") and "]:" in endpoint:
        host, port = endpoint[1:].rsplit("]:", 1)
    elif endpoint.startswith("[") and endpoint.endswith("]"):
        return endpoint[1:-1], None
    elif endpoint.count(":") > 1:
        return endpoint, None
    elif ":" in endpoint:
        host, port = endpoint.rsplit(":", 1)
    else:
        return endpoint, None
    try:
        return host, int(port)
    except ValueError:
        return host, None


def _wireguard_peer_sections(uci_show_output: str, interface_name: str) -> list[str]:
    """从 uci show network 输出中找出指定接口的 peer section。"""

    kind = f"wireguard_{interface_name}"
    named = []
    anonymous = []
    for section, values in network_sections(uci_show_output).items():
        if values.get("") != kind:
            continue
        if section.startswith(f"@{kind}[") and section.endswith("]"):
            index = section[len(kind) + 2:-1]
            if index.isdecimal():
                anonymous.append((int(index), section))
        elif not section.startswith("@"):
            named.append(section)
    # 从后向前删除匿名 section。删除命名 section 也可能改变匿名索引。
    return [section for _, section in sorted(anonymous, reverse=True)] + named


def detect_service_manager(run_command: CommandRunner) -> ServiceManager:
    """按系统环境选择最合适的 wg-quick 服务管理后端。"""

    if shutil.which("systemctl"):
        return SystemdServiceManager(run_command)
    if shutil.which("rc-service") and shutil.which("rc-update"):
        return OpenRCServiceManager(run_command)
    if shutil.which("uci") and shutil.which("ifup") and Path(OPENWRT_WIREGUARD_PROTO).exists():
        return OpenWrtUciManager(run_command)
    if shutil.which("wg-quick"):
        return DirectWgQuickManager(run_command)
    return UnsupportedServiceManager()
