from __future__ import annotations

from contextlib import nullcontext
from dataclasses import dataclass
from functools import lru_cache
import ipaddress
import json
from pathlib import Path
import re
import shlex
import shutil
import sys
from typing import Any

from link42_common.diagnostics import scrub_text_for_log

from .commands import interface_is_absent, require_cleanup_success
from .openwrt_network import (
    OPENWRT_NETWORK_CONFIG,
    OPENWRT_NETWORK_CONFIG_MAX_BYTES as OPENWRT_NETWORK_CONFIG_MAX_BYTES,
    NetworkTransition,
    command_summary,
    network_sections,
    protect_network_file,
    read_network,
    uci_changes,
)
from .system import run_command
from .systemd_state import read_unit_state
from .validation import (
    atomic_write_text,
    ensure_managed_directory,
    managed_child_path,
    read_existing_text,
    validate_interface_name,
)


DEFAULT_GRE_DIR = "/etc/link42/gre"
GRE_CONFIG_MAX_BYTES = 256 * 1024
DEFAULT_GRE_SYSTEMD_UNIT_PATH = "/etc/systemd/system/link42-gre@.service"
OPENWRT_GRE_PROTO_PATH = "/lib/netifd/proto/gre.sh"
SYS_CLASS_NET = Path("/sys/class/net")
# Linux UAPI <linux/if_arp.h>，只允许三层 GRE 与 IP6GRE，不能删除同名网桥或网卡。
GRE_DEVICE_TYPES = {"778", "823"}


@lru_cache(maxsize=1)
def gre_runtime_supported() -> bool:
    """判断当前节点是否具备 GRE 运行条件。"""

    ip_binary = shutil.which("ip")
    if not ip_binary:
        return False
    result = run_command([ip_binary, "tunnel", "help"], allow_failure=True, log_failure=False)
    output = f"{result.get('stdout', '')}\n{result.get('stderr', '')}".lower()
    return result["returncode"] == 0 or "gre" in output


@lru_cache(maxsize=1)
def gre_ipv6_runtime_supported() -> bool:
    """判断当前节点的 iproute2 是否支持 IP6GRE。"""

    ip_binary = shutil.which("ip")
    if not ip_binary:
        return False
    result = run_command([ip_binary, "-6", "tunnel", "help"], allow_failure=True, log_failure=False)
    output = f"{result.get('stdout', '')}\n{result.get('stderr', '')}".lower()
    return "ip6gre" in output


@lru_cache(maxsize=1)
def openwrt_gre_supported() -> bool:
    """判断当前 OpenWrt 节点是否具备 netifd GRE 管理能力。"""

    return bool(
        shutil.which("uci")
        and shutil.which("ifup")
        and shutil.which("ifdown")
        and Path(OPENWRT_GRE_PROTO_PATH).exists()
    )


@lru_cache(maxsize=1)
def openwrt_gre_ipv6_supported() -> bool:
    """判断 OpenWrt netifd 和内核模块是否支持 GRE over IPv6。"""

    if not openwrt_gre_supported():
        return False
    try:
        script = Path(OPENWRT_GRE_PROTO_PATH).read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return False
    module_paths = list(Path("/lib/modules").glob("*/ip6_gre.ko*"))
    module_available = Path("/sys/module/ip6_gre").exists() or bool(module_paths)
    return "proto_grev6_setup" in script and module_available


def openwrt_gre_available() -> bool:
    """判断当前任务是否应走 OpenWrt UCI GRE 后端。"""

    return openwrt_gre_supported()


def refresh_gre_probes() -> None:
    """平台快照过期后，重新检查工具、协议脚本和内核模块。"""

    gre_runtime_supported.cache_clear()
    gre_ipv6_runtime_supported.cache_clear()
    openwrt_gre_supported.cache_clear()
    openwrt_gre_ipv6_supported.cache_clear()


def gre_outer_ip_version(config: dict[str, Any]) -> int:
    """返回 GRE 外层地址版本，兼容未保存显式版本的旧配置。"""

    if config.get("outer_ip_version"):
        return int(config["outer_ip_version"])
    if config.get("outer_local_ip"):
        return validate_gre_outer_address(config["outer_local_ip"], "GRE outer local address").version
    return 4


def validate_gre_outer_address(value: object, label: str = "GRE outer address") -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """校验 GRE 外层地址，并限制 IPv6 zone 只能引用安全的本地接口名。"""

    cleaned = str(value or "").strip()
    try:
        address = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise ValueError(f"{label} must be an IPv4 or IPv6 address") from exc
    scope_id = getattr(address, "scope_id", None)
    if scope_id is not None and (
        address.version != 6 or scope_id in {".", ".."} or scope_id.startswith("-")
        or not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", scope_id, flags=re.ASCII)
    ):
        raise ValueError(f"{label} has an invalid IPv6 zone")
    return address


def gre_outer_address_parts(config: dict[str, Any]) -> tuple[str, str, str | None]:
    """拆分 GRE 外层地址和 IPv6 zone，返回 iproute2/UCI 可用地址及出口设备。"""

    local_address = validate_gre_outer_address(config["outer_local_ip"], "GRE outer local address")
    remote_address = validate_gre_outer_address(config["outer_remote_ip"], "GRE outer remote address")
    if local_address.version != remote_address.version:
        raise ValueError("GRE outer addresses must use the same IP version")
    local_scope = getattr(local_address, "scope_id", None)
    remote_scope = getattr(remote_address, "scope_id", None)
    return (
        str(local_address).split("%", 1)[0],
        str(remote_address).split("%", 1)[0],
        local_scope or remote_scope,
    )


def require_openwrt_gre_family_supported(config: dict[str, Any]) -> None:
    """拒绝当前 OpenWrt 缺少 netifd 或内核支持的 GRE 地址族。"""

    if gre_outer_ip_version(config) == 6 and not openwrt_gre_ipv6_supported():
        raise RuntimeError("OpenWrt does not support GRE over IPv6")


def gre_config_dir(path: str | None = None) -> Path:
    """返回 GRE 配置目录路径。"""

    return Path(path or DEFAULT_GRE_DIR)


def gre_config_path(interface_name: str, config_dir: str | None = None) -> Path:
    """返回指定 GRE 接口的 Link42 配置文件路径。"""

    name = validate_interface_name(interface_name)
    return managed_child_path(gre_config_dir(config_dir), f"{name}.json")


def gre_systemd_unit_path() -> Path:
    """返回 Link42 GRE systemd 模板服务文件路径。"""

    return Path(DEFAULT_GRE_SYSTEMD_UNIT_PATH)


def gre_systemd_unit_name(interface_name: str) -> str:
    """返回指定 GRE 接口对应的 systemd unit 名称。"""

    return f"link42-gre@{validate_interface_name(interface_name)}.service"


def systemctl_command() -> str:
    """返回 systemctl 命令路径。"""

    return shutil.which("systemctl") or "systemctl"


def gre_systemd_available() -> bool:
    """判断当前节点是否可以使用 systemd 管理 GRE 持久化。"""

    return bool(shutil.which("systemctl")) and Path("/run/systemd/system").exists()


def agent_source_pythonpath() -> str | None:
    """返回源码运行时需要注入给 systemd 的 Python 模块搜索路径。"""

    agent_root = Path(__file__).resolve().parents[1]
    repo_root = Path(__file__).resolve().parents[3]
    packages_root = repo_root / "packages"
    paths = [path for path in [agent_root, packages_root] if path.exists()]
    if not paths:
        return None
    return ":".join(str(path) for path in paths)


def agent_binary_path() -> str:
    """返回 systemd unit 调用当前 Agent 的命令行。"""

    if getattr(sys, "frozen", False):
        return shlex.quote(sys.executable).replace("%", "%%")
    discovered = shutil.which("link42-agent")
    if discovered:
        return shlex.quote(discovered)
    return f"{shlex.quote(sys.executable)} -m link42_agent.main"


def render_gre_systemd_unit(config_dir: str | None = None) -> str:
    """渲染 Link42 GRE systemd 模板服务。"""

    service_environment = [systemd_environment_line("LINK42_GRE_DIR", str(gre_config_dir(config_dir)))]
    if not getattr(sys, "frozen", False) and not shutil.which("link42-agent"):
        source_pythonpath = agent_source_pythonpath()
        if source_pythonpath:
            service_environment.append(systemd_environment_line("PYTHONPATH", source_pythonpath))

    return "\n".join(
        [
            "[Unit]",
            "Description=Link42 GRE tunnel %i",
            "After=network-online.target",
            "Wants=network-online.target",
            "",
            "[Service]",
            "Type=oneshot",
            "RemainAfterExit=yes",
            *service_environment,
            f"ExecStart={agent_binary_path()} gre-start %i",
            f"ExecStop={agent_binary_path()} gre-stop %i",
            "",
            "[Install]",
            "WantedBy=multi-user.target",
            "",
        ]
    )


def systemd_environment_line(name: str, value: str) -> str:
    """渲染不会被 systemd 变量/specifier 解析或换行截断的 Environment 行。"""

    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
        raise ValueError("invalid systemd environment variable name")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
        raise ValueError("systemd environment value contains control characters")
    if re.fullmatch(r"[A-Za-z0-9_/:.+=@%,-]+", value):
        escaped = value.replace("%", "%%")
        return f"Environment={name}={escaped}"
    escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%")
    return f'Environment="{name}={escaped}"'


def install_gre_systemd_unit(config_dir: str | None = None, dry_run: bool = False) -> dict[str, Any]:
    """安装或更新 GRE systemd 模板服务文件。"""

    path = gre_systemd_unit_path()
    content = render_gre_systemd_unit(config_dir)
    if dry_run:
        return {"changed": True, "unit_path": str(path), "content": content, "dry_run": True}
    ensure_managed_directory(path.parent)
    atomic_write_text(path, content, mode=0o644)
    return {"changed": True, "unit_path": str(path)}


def _gre_number(value: object, label: str, minimum: int, maximum: int) -> int:
    """允许旧配置中的十进制字符串，拒绝布尔值、小数及其他隐式转换。"""

    text = str(value).strip()
    if not re.fullmatch(r"[0-9]{1,10}", text) or not minimum <= int(text) <= maximum:
        raise ValueError(f"{label} must be between {minimum} and {maximum}")
    return int(text)


def _gre_addresses(value: object, *, interface: bool) -> list[str]:
    if value is None:
        return []
    label = "GRE tunnel address" if interface else "GRE route"
    if not isinstance(value, list) or len(value) > (128 if interface else 256):
        raise ValueError(f"invalid {label} list")
    return [_validate_gre_cidr(item, label, interface=interface) for item in value if str(item).strip()]


def normalize_gre_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """清洗 Agent GRE 任务 payload，确保后续渲染字段稳定。"""

    outer_local_ip = str(payload["outer_local_ip"]).strip()
    outer_remote_ip = str(payload["outer_remote_ip"]).strip()
    local_address = validate_gre_outer_address(outer_local_ip, "GRE outer local address")
    remote_address = validate_gre_outer_address(outer_remote_ip, "GRE outer remote address")
    if local_address.version != remote_address.version:
        raise ValueError("GRE outer addresses must use the same IP version")
    tunnel_ips = _gre_addresses(payload.get("tunnel_ips"), interface=True)
    routes = _gre_addresses(payload.get("routes"), interface=False)
    mtu = 1456 if local_address.version == 6 else 1476
    if payload.get("mtu") is not None:
        mtu = _gre_number(payload["mtu"], "GRE MTU", 576, 9000)
    if mtu < 1280 and any(":" in address for address in tunnel_ips):
        raise ValueError("IPv6 GRE MTU must be at least 1280")
    ttl = _gre_number(payload["ttl"], "GRE TTL", 1, 255) if payload.get("ttl") is not None else None
    key = str(payload["key"]).strip() if payload.get("key") is not None else ""
    if key:
        _gre_number(key, "GRE key", 0, 4294967295)
    pmtudisc = payload.get("pmtudisc", True)
    if not isinstance(pmtudisc, bool):
        raise ValueError("GRE pmtudisc must be a boolean")
    encaplimit = payload.get("encaplimit")
    config: dict[str, Any] = {
        "interface_name": validate_interface_name(payload["interface_name"]),
        "previous_interface_name": (
            validate_interface_name(payload["previous_interface_name"], "previous interface name")
            if str(payload.get("previous_interface_name") or "").strip()
            else None
        ),
        "outer_local_ip": outer_local_ip,
        "outer_remote_ip": outer_remote_ip,
        "outer_ip_version": local_address.version,
        "tunnel_ips": tunnel_ips,
        "routes": routes,
        "mtu": mtu,
        "key": key or None,
        "ttl": ttl,
        "pmtudisc": pmtudisc,
        "encaplimit": _gre_number(encaplimit, "encaplimit", 0, 255) if encaplimit is not None else None,
    }
    if config["previous_interface_name"] == config["interface_name"]:
        config["previous_interface_name"] = None
    identity = _gre_identity(payload)
    if identity is not None:
        config["config_identity"] = identity
    if config["outer_ip_version"] == 4 and config["ttl"] is not None and not config["pmtudisc"]:
        raise ValueError("GRE ttl requires PMTU discovery")
    if config["outer_ip_version"] == 4 and config["encaplimit"] is not None:
        raise ValueError("encaplimit is only supported by GRE over IPv6")
    return config


def _validate_gre_cidr(value: object, label: str, *, interface: bool = False) -> str:
    """校验 GRE 地址/路由为无 zone 的单行 CIDR，防止 iproute2 参数注入。"""

    text = str(value).strip()
    if not text or any(ord(char) < 0x21 or ord(char) == 0x7F for char in text) or "%" in text:
        raise ValueError(f"{label} contains unsupported characters")
    try:
        parsed = ipaddress.ip_interface(text) if interface else ipaddress.ip_network(text, strict=False)
    except ValueError as exc:
        raise ValueError(f"invalid {label}") from exc
    return str(parsed)


def write_gre_config(config: dict[str, Any], config_dir: str | None = None) -> Path:
    """把 GRE 配置写入 Link42 管理目录。"""

    target = gre_config_path(config["interface_name"], config_dir)
    ensure_managed_directory(target.parent)
    # 改名仅属于当前部署任务。开机重启时旧名字可能已属于另一条连接。
    transient = {"previous_interface_name", "previous_outer_ip_version", "previous_control_separate"}
    persistent = {key: value for key, value in config.items() if key not in transient}
    content = json.dumps(persistent, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    if len(content.encode("utf-8")) > GRE_CONFIG_MAX_BYTES:
        raise ValueError("GRE config is too large")
    # 状态采集可能等待服务管理器响应，写入前重新确认期间没有发生接管。
    _check_gre_instance(config, config_dir)
    atomic_write_text(target, content)
    return target


def read_gre_config_snapshot(path: Path) -> str | None:
    """读取待恢复的 GRE 配置并限制其大小，避免异常文件耗尽 Agent 内存。"""

    if not path.exists():
        return None
    if path.stat().st_size > GRE_CONFIG_MAX_BYTES:
        raise ValueError("GRE config file is too large")
    return read_existing_text(path)


def restore_gre_config(path: Path, old_content: str | None) -> None:
    """恢复 GRE 持久化配置，避免运行失败后留下半写入文件。"""

    if old_content is None:
        path.unlink(missing_ok=True)
    else:
        atomic_write_text(path, old_content)


def delete_gre_config_file(interface_name: str | None, config_dir: str | None = None, dry_run: bool = False) -> dict[str, Any]:
    """删除指定 GRE 接口的 Link42 配置文件，接口名为空时只返回未删除。"""

    cleaned = str(interface_name or "").strip()
    if not cleaned:
        return {"interface_name": None, "config_path": None, "deleted": False}
    path = gre_config_path(cleaned, config_dir)
    deleted = False
    if not dry_run and path.exists():
        path.unlink()
        deleted = True
    return {"interface_name": cleaned, "config_path": str(path), "deleted": deleted, "dry_run": dry_run}


def read_gre_config(payload: dict[str, Any], config_dir: str | None = None) -> dict[str, Any]:
    """读取 Link42 管理的 GRE 配置文件。"""

    interface_name = validate_interface_name(payload["interface_name"])
    path = gre_config_path(interface_name, config_dir)
    if not path.exists():
        return {"exists": False, "config_path": str(path), "config": None}
    if path.stat().st_size > GRE_CONFIG_MAX_BYTES:
        raise ValueError("GRE config file is too large")
    return {"exists": True, "config_path": str(path), "config": json.loads(read_existing_text(path))}


def _gre_identity(payload: dict[str, Any]) -> str | None:
    identity = payload.get("config_identity", payload.get("ipam_owner"))
    if identity is not None and (not isinstance(identity, str) or not identity.strip()):
        raise ValueError("invalid GRE configuration identity")
    return identity


def _check_gre_instance(payload: dict[str, Any], config_dir: str | None) -> None:
    """旧 JSON 只有名称。新配置还绑定主控实例，已复用的名称不能被迟到的操作清理。"""

    identity = _gre_identity(payload)
    if identity is None:
        return
    for name in (payload["interface_name"], payload.get("previous_interface_name")):
        if not name:
            continue
        snapshot = read_gre_config({"interface_name": name}, config_dir)
        if not snapshot["exists"]:
            continue
        saved = snapshot["config"]
        if (
            not isinstance(saved, dict) or saved.get("interface_name") != name
            or _gre_identity(saved) not in (None, identity)
        ):
            raise RuntimeError(f"GRE configuration belongs to a different instance: {name}")


def _check_gre_rollback(config: dict[str, Any], config_dir: str | None, failure: Exception) -> None:
    """如果服务操作期间文件已被其他实例接管，不能把它覆盖为回退快照。"""

    try:
        _check_gre_instance(config, config_dir)
    except Exception as changed:
        raise RuntimeError(
            f"{scrub_text_for_log(failure)}; GRE cleanup incomplete: {scrub_text_for_log(changed)}"
        ) from failure


def require_managed_gre_device(interface_name: str, config_dir: str | None) -> bool:
    """现存设备须同时符合内核类型与本地管理记录，设备缺失支持首次部署和重复清理。"""

    name = validate_interface_name(interface_name)
    device = SYS_CLASS_NET / name
    try:
        kind = (device / "type").read_text(encoding="ascii").strip()
    except FileNotFoundError as exc:
        if SYS_CLASS_NET.is_dir():
            try:
                device.lstat()
            except FileNotFoundError:
                return False
            except OSError:
                pass
        raise RuntimeError(f"cannot determine device type for {name}") from exc
    except (OSError, ValueError) as exc:
        raise RuntimeError(f"cannot determine device type for {name}") from exc
    if kind not in GRE_DEVICE_TYPES:
        raise RuntimeError(f"refusing to modify a non-GRE device: {name}")
    saved = read_gre_config({"interface_name": name}, config_dir).get("config")
    if not isinstance(saved, dict) or saved.get("interface_name") != name:
        raise RuntimeError(f"cannot confirm Link42 ownership of GRE device: {name}")
    return True


def ip_command() -> str:
    """返回 iproute2 命令路径。"""

    return shutil.which("ip") or "ip"


def uci_command() -> str:
    """返回 OpenWrt uci 命令路径。"""

    return shutil.which("uci") or "uci"


def ifup_command() -> str:
    """返回 OpenWrt ifup 命令路径。"""

    return shutil.which("ifup") or "ifup"


def ifdown_command() -> str:
    """返回 OpenWrt ifdown 命令路径。"""

    return shutil.which("ifdown") or "ifdown"


def gre_tunnel_add_command(config: dict[str, Any]) -> list[str]:
    """生成创建 GRE tunnel 的 ip 命令。"""

    outer_ip_version = gre_outer_ip_version(config)
    local_text, remote_text, tunnel_device = gre_outer_address_parts(config)
    command = [ip_command()]
    if outer_ip_version == 6:
        command.append("-6")
    command.extend([
        "tunnel",
        "add",
        config["interface_name"],
        "mode",
        "ip6gre" if outer_ip_version == 6 else "gre",
        "local",
        local_text,
        "remote",
        remote_text,
    ])
    if tunnel_device:
        command.extend(["dev", tunnel_device])
    if config.get("key"):
        command.extend(["key", str(config["key"])])
    if config.get("ttl") is not None:
        command.extend(["hoplimit" if outer_ip_version == 6 else "ttl", str(config["ttl"])])
    if outer_ip_version == 6:
        command.extend(["encaplimit", str(config["encaplimit"]) if config.get("encaplimit") is not None else "none"])
    if outer_ip_version == 4:
        command.append("pmtudisc" if config.get("pmtudisc", True) else "nopmtudisc")
    return command


def gre_route_replace_command(route: str, interface_name: str) -> list[str]:
    """根据路由网段版本生成 IPv4 或 IPv6 route replace 命令。"""

    network = ipaddress.ip_network(route, strict=False)
    if network.version == 6:
        return [ip_command(), "-6", "route", "replace", route, "dev", interface_name]
    return [ip_command(), "route", "replace", route, "dev", interface_name]


def gre_start_commands(config: dict[str, Any]) -> list[list[str]]:
    """生成启动 GRE 接口所需的命令序列。"""

    interface_name = config["interface_name"]
    commands: list[list[str]] = []
    previous_interface_name = config.get("previous_interface_name")
    if previous_interface_name and previous_interface_name != interface_name:
        # 同一组 local/remote/key 不能同时创建两个 GRE 接口，改名时必须先移除旧接口。
        commands.append([ip_command(), "link", "del", previous_interface_name])
    commands.append([ip_command(), "link", "del", interface_name])
    commands.append(gre_tunnel_add_command(config))
    for tunnel_ip in config["tunnel_ips"]:
        commands.append([ip_command(), "addr", "add", tunnel_ip, "dev", interface_name])
    commands.append([ip_command(), "link", "set", "dev", interface_name, "mtu", str(config["mtu"]), "up"])
    for route in config["routes"]:
        commands.append(gre_route_replace_command(route, interface_name))
    return commands


def openwrt_gre_addr_section(interface_name: str) -> str:
    """返回承载 GRE 隧道内地址的 OpenWrt static 接口名。"""

    return f"{interface_name}_addr"


def openwrt_gre_device_name(interface_name: str, outer_ip_version: int = 4) -> str:
    """返回 OpenWrt netifd 为 GRE section 生成的内核设备名。"""

    return f"gre6-{interface_name}" if outer_ip_version == 6 else f"gre4-{interface_name}"


def openwrt_route_section(interface_name: str, version: int, index: int) -> str:
    """返回 Link42 管理的 OpenWrt route/route6 section 名称。"""

    family = "r6" if version == 6 else "r4"
    return f"{interface_name}_{family}_{index}"


def openwrt_gre_managed_sections(
    uci_show_output: str, interface_name: str, generated: set[str] | None = None,
) -> list[str]:
    """只删除拥有本连接标记的 section，防止地址别名和路由名覆盖用户配置。"""

    if "." in interface_name:
        raise ValueError("OpenWrt interface section name must not contain dots")
    protected = {interface_name, openwrt_gre_addr_section(interface_name)}
    sections = network_sections(uci_show_output)
    managed = {key for key, fields in sections.items() if fields.get("link42_gre_name") == interface_name}
    conflicts = (protected | (generated or set())).intersection(sections) - managed
    if conflicts:
        raise RuntimeError(f"OpenWrt network section already in use: {min(conflicts)}")
    return sorted(managed, key=lambda value: (value in protected, value))


def openwrt_delete_gre_config_commands(interface_name: str, generated: set[str] | None = None) -> list[list[str]]:
    """生成删除 OpenWrt GRE UCI 配置的命令序列。"""

    output = read_network(run_command, uci_command())
    sections = openwrt_gre_managed_sections(output, interface_name, generated)
    return [[uci_command(), "-q", "delete", f"network.{section}"] for section in sections]


def openwrt_route_set_commands(interface_name: str, addr_section: str, routes: list[str]) -> list[list[str]]:
    """生成 OpenWrt GRE 静态路由 UCI 命令。"""

    commands: list[list[str]] = []
    ipv4_index = 0
    ipv6_index = 0
    for route in routes:
        network = ipaddress.ip_network(route, strict=False)
        if network.version == 6:
            section = openwrt_route_section(interface_name, 6, ipv6_index)
            ipv6_index += 1
            commands.extend(
                [
                    [uci_command(), "set", f"network.{section}=route6"],
                    [uci_command(), "set", f"network.{section}.interface={addr_section}"],
                    [uci_command(), "set", f"network.{section}.target={network.with_prefixlen}"],
                    [uci_command(), "set", f"network.{section}.link42_gre_name={interface_name}"],
                ]
            )
            continue
        section = openwrt_route_section(interface_name, 4, ipv4_index)
        ipv4_index += 1
        commands.extend(
            [
                [uci_command(), "set", f"network.{section}=route"],
                [uci_command(), "set", f"network.{section}.interface={addr_section}"],
                [uci_command(), "set", f"network.{section}.target={network.network_address}"],
                [uci_command(), "set", f"network.{section}.netmask={network.netmask}"],
                [uci_command(), "set", f"network.{section}.link42_gre_name={interface_name}"],
            ]
        )
    return commands


def openwrt_apply_gre_commands(config: dict[str, Any], *, autostart: bool = True) -> list[list[str]]:
    """生成 OpenWrt GRE UCI 配置命令，隧道地址通过 static alias 承载。"""

    interface_name = config["interface_name"]
    addr_section = openwrt_gre_addr_section(interface_name)
    outer_ip_version = gre_outer_ip_version(config)
    local_outer_ip, remote_outer_ip, tunnel_device = gre_outer_address_parts(config)
    proto = "grev6" if outer_ip_version == 6 else "gre"
    local_field = "ip6addr" if outer_ip_version == 6 else "ipaddr"
    remote_field = "peer6addr" if outer_ip_version == 6 else "peeraddr"
    auto_value = "1" if autostart else "0"
    commands: list[list[str]] = []
    commands.extend(
        [
            [uci_command(), "set", f"network.{interface_name}=interface"],
            [uci_command(), "set", f"network.{interface_name}.proto={proto}"],
            [uci_command(), "set", f"network.{interface_name}.{local_field}={local_outer_ip}"],
            [uci_command(), "set", f"network.{interface_name}.{remote_field}={remote_outer_ip}"],
            [uci_command(), "set", f"network.{interface_name}.mtu={config['mtu']}"],
            [uci_command(), "set", f"network.{interface_name}.auto={auto_value}"],
            [uci_command(), "set", f"network.{interface_name}.link42_managed=1"],
            [uci_command(), "set", f"network.{interface_name}.link42_gre_name={interface_name}"],
            [uci_command(), "set", f"network.{addr_section}=interface"],
            [uci_command(), "set", f"network.{addr_section}.proto=static"],
            [uci_command(), "set", f"network.{addr_section}.device=@{interface_name}"],
            [uci_command(), "set", f"network.{addr_section}.auto={auto_value}"],
            [uci_command(), "set", f"network.{addr_section}.link42_managed=1"],
            [uci_command(), "set", f"network.{addr_section}.link42_gre_name={interface_name}"],
        ]
    )
    if tunnel_device:
        commands.append([uci_command(), "set", f"network.{interface_name}.tunlink={tunnel_device}"])
    if outer_ip_version == 4:
        commands.append([uci_command(), "set", f"network.{interface_name}.df={'1' if config.get('pmtudisc', True) else '0'}"])
    if config.get("ttl") is not None:
        commands.append([uci_command(), "set", f"network.{interface_name}.ttl={config['ttl']}"])
    if outer_ip_version == 6:
        encaplimit = config.get("encaplimit")
        commands.append([uci_command(), "set", f"network.{interface_name}.encaplimit={encaplimit if encaplimit is not None else 'none'}"])
    if config.get("key"):
        commands.append([uci_command(), "set", f"network.{interface_name}.ikey={config['key']}"])
        commands.append([uci_command(), "set", f"network.{interface_name}.okey={config['key']}"])
    for tunnel_ip in config["tunnel_ips"]:
        address = ipaddress.ip_interface(tunnel_ip)
        field = "ip6addr" if address.version == 6 else "ipaddr"
        commands.append([uci_command(), "add_list", f"network.{addr_section}.{field}={tunnel_ip}"])
    commands.extend(openwrt_route_set_commands(interface_name, addr_section, config["routes"]))
    keys = (command[2].partition("=")[0].removeprefix("network.") for command in commands)
    generated = {key for key in keys if "." not in key}
    cleanup = openwrt_delete_gre_config_commands(interface_name, generated)
    return [*cleanup, *commands, [uci_command(), "commit", "network"]]


def run_openwrt_gre_commands(
    commands: list[list[str]], transition: NetworkTransition | None = None,
) -> list[dict[str, Any]]:
    """仅忽略 ifdown 已确认的设备不存在。已查明的旧 section 删除失败时不能继续。"""

    results: list[dict[str, Any]] = []
    if not commands:
        return results
    transition = transition or NetworkTransition(run_command, uci_command(), ifup_command(), ifdown_command())
    with uci_changes(run_command, uci_command(), transition=transition):
        expected: dict[str, bool] = {}
        for command in commands:
            if command[0] in (transition.ifup, transition.ifdown):
                expected[command[1]] = command[0] == transition.ifup
        transition.capture(list(reversed(expected)))
        for command in commands:
            stopping = command[0] == transition.ifdown
            if stopping or command[0] == transition.ifup:
                transition.touched = True
                result = run_command(command, allow_failure=stopping)
            else:
                result = transition.change(command)
            if stopping:
                require_cleanup_success(result)
            results.append(result)
        transition.verify(expected)
    return results


def _configure_openwrt_gre(
    config: dict[str, Any], config_dir: str | None, dry_run: bool, *, start: bool,
) -> dict[str, Any]:
    """部署和启动共用网络快照、JSON 写入与失败恢复，启动另外调用 netifd。"""

    require_openwrt_gre_family_supported(config)
    name = config["interface_name"]
    path = gre_config_path(name, config_dir)
    response = {"changed": True, "service_backend": "openwrt-uci", "config_path": str(path)}
    transition = NetworkTransition(run_command, uci_command(), ifup_command(), ifdown_command())
    with nullcontext() if dry_run else protect_network_file(OPENWRT_NETWORK_CONFIG, transition):
        if not dry_run:
            _check_gre_instance(config, config_dir)
        commands = openwrt_apply_gre_commands(config)
        if start:
            previous = config.get("previous_interface_name")
            if previous and previous != name:
                # 旧隧道与新隧道可能使用同一组外层地址和 key，必须在同次 UCI 提交中切换。
                cleanup = openwrt_delete_gre_config_commands(previous)
                owned = {command[-1] for command in cleanup}
                stop = [
                    [ifdown_command(), section] for section in (openwrt_gre_addr_section(previous), previous)
                    if f"network.{section}" in owned
                ]
                commands = [*stop, *cleanup, *commands]
            address = openwrt_gre_addr_section(name)
            commands.extend([
                [ifdown_command(), address], [ifdown_command(), name],
                [ifup_command(), name], [ifup_command(), address],
            ])
            response["runtime_status"] = "running"
        if dry_run:
            return {**response, "dry_run": True, "commands": commands}
        old_content = read_gre_config_snapshot(path)
        write_gre_config(config, config_dir)
        try:
            response.update(command_summary(run_openwrt_gre_commands(commands, transition)))
            if start:
                _check_gre_instance(config, config_dir)
                response["previous_config_cleanup"] = delete_gre_config_file(config.get("previous_interface_name"), config_dir)
        except Exception as failure:
            _check_gre_rollback(config, config_dir, failure)
            restore_gre_config(path, old_content)
            raise
    return response


def apply_openwrt_gre_config(config: dict[str, Any], config_dir: str | None = None, dry_run: bool = False) -> dict[str, Any]:
    """写入 OpenWrt GRE UCI 配置，不主动拉起接口。"""

    return _configure_openwrt_gre(config, config_dir, dry_run, start=False)


def start_openwrt_gre_interface(config: dict[str, Any], config_dir: str | None = None, dry_run: bool = False) -> dict[str, Any]:
    """通过 OpenWrt netifd 启动 GRE 隧道和承载地址的 static 接口。"""

    return _configure_openwrt_gre(config, config_dir, dry_run, start=True)


def stop_openwrt_gre_interface(interface_name: str, dry_run: bool = False) -> dict[str, Any]:
    """只停止本连接确实创建过的接口，部分部署后也可幂等重试。"""

    address = openwrt_gre_addr_section(interface_name)
    sections = [address, interface_name]
    transition = NetworkTransition(run_command, uci_command(), ifup_command(), ifdown_command())
    with nullcontext() if dry_run else protect_network_file(OPENWRT_NETWORK_CONFIG, transition):
        if not dry_run:
            managed = openwrt_gre_managed_sections(read_network(run_command, uci_command()), interface_name)
            transition.require_inactive([section for section in sections if section not in managed])
            sections = [section for section in sections if section in managed]
        commands = [[ifdown_command(), section] for section in sections]
        commands.extend([uci_command(), "-q", "set", f"network.{section}.auto=0"] for section in sections)
        if commands:
            commands.append([uci_command(), "commit", "network"])
        response = {"changed": bool(commands), "service_backend": "openwrt-uci", "runtime_status": "stopped"}
        if dry_run:
            return {**response, "dry_run": True, "commands": commands}
        results = run_openwrt_gre_commands(commands, transition)
        transition.require_inactive([interface_name, address])
        return {**response, **command_summary(results)}


def delete_openwrt_gre_config_file(interface_name: str | None, config_dir: str | None = None, dry_run: bool = False) -> dict[str, Any]:
    """同时删除 OpenWrt GRE UCI 配置和 Link42 JSON 配置。"""

    cleaned = str(interface_name or "").strip()
    if not cleaned:
        return {"interface_name": None, "config_path": None, "deleted": False}
    path = gre_config_path(cleaned, config_dir)
    transition = NetworkTransition(run_command, uci_command(), ifup_command(), ifdown_command())
    with nullcontext() if dry_run else protect_network_file(OPENWRT_NETWORK_CONFIG, transition):
        commands = openwrt_delete_gre_config_commands(cleaned)
        if commands:
            commands.append([uci_command(), "commit", "network"])
        if dry_run:
            config = delete_gre_config_file(cleaned, config_dir, dry_run=True)
            return {**config, "service_backend": "openwrt-uci", "commands": commands, "dry_run": True}
        transition.require_inactive([cleaned, openwrt_gre_addr_section(cleaned)])
        old_content = read_gre_config_snapshot(path)
        # 本地文件移除失败时不应先清空网络配置。
        config = delete_gre_config_file(cleaned, config_dir)
        try:
            results = run_openwrt_gre_commands(commands, transition)
        except Exception:
            restore_gre_config(path, old_content)
            raise
    return {**config, "service_backend": "openwrt-uci", **command_summary(results)}


def gre_systemd_start_commands(config: dict[str, Any]) -> list[list[str]]:
    """生成通过 systemd 启动 GRE 接口所需的命令序列。"""

    interface_name = config["interface_name"]
    commands: list[list[str]] = []
    previous_interface_name = config.get("previous_interface_name")
    if previous_interface_name and previous_interface_name != interface_name:
        cleanup_commands = [
            [systemctl_command(), "disable", "--now", gre_systemd_unit_name(previous_interface_name)],
            [ip_command(), "link", "del", previous_interface_name],
        ]
    else:
        cleanup_commands = []
    commands.extend(cleanup_commands)
    commands.extend(
        [
            [systemctl_command(), "daemon-reload"],
            [systemctl_command(), "enable", gre_systemd_unit_name(interface_name)],
            [systemctl_command(), "restart", gre_systemd_unit_name(interface_name)],
        ]
    )
    return commands


def apply_gre_config(payload: dict[str, Any], config_dir: str | None = None, dry_run: bool = False) -> dict[str, Any]:
    """写入 GRE 配置，不直接改动运行中接口。"""

    config = normalize_gre_payload(payload)
    if openwrt_gre_available():
        return apply_openwrt_gre_config(config, config_dir, dry_run=dry_run)
    path = gre_config_path(config["interface_name"], config_dir)
    if not dry_run:
        _check_gre_instance(config, config_dir)
        require_managed_gre_device(config["interface_name"], config_dir)
        write_gre_config(config, config_dir)
    return {"changed": not dry_run, "config_path": str(path), "config": config, "dry_run": dry_run}


def _run_gre_link_command(
    command: list[str], config_dir: str | None, owner: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """删除旧设备或禁用旧服务时只忽略已不存在的目标。"""

    disabling = command[1:3] == ["disable", "--now"]
    removing = command[1:3] == ["link", "del"]
    if owner is not None and (removing or disabling or command[1] == "restart"):
        _check_gre_instance(owner, config_dir)
    if removing:
        require_managed_gre_device(command[3], config_dir)
    result = run_command(command, allow_failure=disabling or removing)
    if disabling or removing:
        require_cleanup_success(result, service=disabling)
    return result


@dataclass(frozen=True)
class _GreBefore:
    name: str
    config: dict[str, Any] | None
    device_up: bool | None
    service_active: bool
    startup: str

    @classmethod
    def capture(cls, name: str, config_dir: str | None, systemd: bool) -> _GreBefore:
        # 已知设备没有可重建的原配置时，拒绝先删后试。
        device = require_managed_gre_device(name, config_dir)
        active, startup = (
            read_unit_state(run_command, systemctl_command(), gre_systemd_unit_name(name))
            if systemd else (False, "disabled")
        )
        saved: dict[str, Any] | None = None
        if device or active:
            raw = read_gre_config({"interface_name": name}, config_dir).get("config")
            if not isinstance(raw, dict) or raw.get("interface_name") != name:
                raise RuntimeError(f"cannot restore GRE service without its original config: {name}")
            saved = normalize_gre_payload({**raw, "previous_interface_name": None})
        up: bool | None = None
        if device:
            # sysfs flags 的最低位是 IFF_UP，GRE 的 operstate 常常是 unknown。
            flags = (SYS_CLASS_NET / name / "flags").read_text(encoding="ascii")
            up = bool(int(flags.strip(), 0) & 1)
        return cls(name, saved, up, active, startup)

    def restore_device(self, config_dir: str | None) -> None:
        if self.service_active:
            run_command([systemctl_command(), "restart", gre_systemd_unit_name(self.name)], False)
        elif self.device_up is not None and self.config is not None:
            if not require_managed_gre_device(self.name, config_dir):
                # 创建前已经确认不存在。不得重放旧改名指令或删除新出现的同名设备。
                for command in gre_start_commands(self.config)[1:]:
                    _run_gre_link_command(command, config_dir)
        if self.device_up is False:
            run_command([ip_command(), "link", "set", "dev", self.name, "down"], False)

    def restore_startup(self) -> None:
        unit = gre_systemd_unit_name(self.name)
        if self.startup == "disabled":
            result = run_command([systemctl_command(), "disable", unit], True)
            require_cleanup_success(result, service=True)
        else:
            flag = ["--runtime"] if self.startup == "enabled-runtime" else []
            if flag:
                run_command([systemctl_command(), "disable", unit], False)
            run_command([systemctl_command(), "enable", *flag, unit], False)


def _restore_linux_gre(
    config_dir: str | None, targets: list[_GreBefore], original: str | None,
    attempted: list[list[str]], failure: Exception, created: bool,
) -> None:
    """先清除本次残留，恢复磁盘，再按变更前状态恢复各服务。任意恢复失败都交给主控。"""

    current = targets[0].name
    requested_restart = any(command[1] == "restart" for command in attempted)
    errors: list[str] = []
    if requested_restart:
        try:
            stopped = run_command([systemctl_command(), "stop", gre_systemd_unit_name(current)], True)
            require_cleanup_success(stopped, service=True)
        except Exception as exc:
            errors.append(scrub_text_for_log(exc))
    if created or requested_restart:
        try:
            if created or require_managed_gre_device(current, config_dir):
                _run_gre_link_command([ip_command(), "link", "del", current], config_dir)
        except Exception as exc:
            errors.append(scrub_text_for_log(exc))
    config_restored = False
    try:
        # 清理失败时需保留管理文件，后续重试才能核实设备归属。
        if original is not None or not errors:
            restore_gre_config(gre_config_path(current, config_dir), original)
            config_restored = True
    except Exception as exc:
        errors.append(scrub_text_for_log(exc))
    for target in targets:
        unit = gre_systemd_unit_name(target.name)
        if any(cmd[1] in {"enable", "disable"} and cmd[-1] == unit for cmd in attempted):
            try:
                target.restore_startup()
            except Exception as exc:
                errors.append(scrub_text_for_log(exc))
        stopped_target = any(
            (cmd[1:3] == ["link", "del"] and cmd[-1] == target.name)
            or (cmd[-1] == unit and (cmd[1] == "restart" or "--now" in cmd))
            for cmd in attempted
        )
        if stopped_target and (config_restored or target.name != current):
            try:
                target.restore_device(config_dir)
            except Exception as exc:
                errors.append(scrub_text_for_log(exc))
    if errors:
        raise RuntimeError(
            f"{scrub_text_for_log(failure)}; GRE cleanup incomplete: {'; '.join(errors)}"
        ) from failure


def start_gre_interface(
    payload: dict[str, Any],
    config_dir: str | None = None,
    dry_run: bool = False,
    use_service: bool = True,
) -> dict[str, Any]:
    """在同一次任务内替换配置并启动，失败后恢复先前的设备和开机自启设置。"""

    config = normalize_gre_payload(payload)
    if use_service and openwrt_gre_available():
        return start_openwrt_gre_interface(config, config_dir, dry_run=dry_run)
    current = config["interface_name"]
    previous = config["previous_interface_name"]
    path = gre_config_path(current, config_dir)
    systemd = use_service and gre_systemd_available()
    plan = gre_systemd_start_commands(config) if systemd else gre_start_commands(config)
    response: dict[str, Any] = {"changed": True, "runtime_status": "running"}
    if systemd:
        response["service_backend"] = "systemd"
    if dry_run:
        if systemd:
            response["unit"] = install_gre_systemd_unit(config_dir, dry_run=True)
        return {**response, "dry_run": True, "commands": plan, "config_path": str(path)}

    _check_gre_instance(config, config_dir)
    names = [current, previous] if previous else [current]
    targets = [_GreBefore.capture(name, config_dir, systemd) for name in names]
    old_content = read_gre_config_snapshot(path)
    attempted: list[list[str]] = []
    commands: list[dict[str, Any]] = []
    created = False
    write_gre_config(config, config_dir)
    try:
        # systemd ExecStart 按名称读取 JSON，必须在文件写入后调用。
        if systemd:
            response["unit"] = install_gre_systemd_unit(config_dir)
        for command in plan:
            attempted.append(command)
            commands.append(_run_gre_link_command(command, config_dir, config))
            if "tunnel" in command and "add" in command:
                created = True
        _check_gre_instance(config, config_dir)
        response["previous_config_cleanup"] = delete_gre_config_file(previous, config_dir)
    except Exception as failure:
        _check_gre_rollback(config, config_dir, failure)
        _restore_linux_gre(config_dir, targets, old_content, attempted, failure, created)
        raise
    return {**response, **command_summary(commands)}


def start_gre_from_config(interface_name: str, config_dir: str | None = None, dry_run: bool = False) -> dict[str, Any]:
    """从 Link42 GRE 配置文件直接启动接口，供 systemd 模板服务调用。"""

    config = read_gre_config({"interface_name": interface_name}, config_dir)
    if not config.get("exists") or not isinstance(config.get("config"), dict):
        raise RuntimeError(f"GRE config not found: {interface_name}")
    saved = config["config"]
    if saved.get("interface_name") != interface_name:
        raise ValueError("GRE config interface name does not match the requested interface")
    # 兼容旧版持久化了单次清理指令的 JSON。
    saved.pop("previous_interface_name", None)
    return start_gre_interface(saved, config_dir, dry_run=dry_run, use_service=False)


def gre_systemd_stop_commands(interface_name: str) -> list[list[str]]:
    """生成通过 systemd 停止 GRE 接口所需的命令序列。"""

    return [
        [systemctl_command(), "disable", "--now", gre_systemd_unit_name(interface_name)],
        [ip_command(), "link", "del", interface_name],
    ]


def _stop_one_gre(
    interface_name: str, owner: dict[str, Any], *, dry_run: bool, use_service: bool, config_dir: str | None, openwrt: bool,
) -> dict[str, Any]:
    """停止单个已校验的接口，保留配置文件以便恢复。"""

    if openwrt:
        return stop_openwrt_gre_interface(interface_name, dry_run=dry_run)
    if use_service and gre_systemd_available():
        service_commands = gre_systemd_stop_commands(interface_name)
        if dry_run:
            return {
                "changed": True,
                "dry_run": True,
                "service_backend": "systemd",
                "commands": service_commands,
                "runtime_status": "stopped",
            }
        require_managed_gre_device(interface_name, config_dir)
        results = [_run_gre_link_command(command, config_dir, owner) for command in service_commands]
        return {
            "changed": any(result["returncode"] == 0 for result in results),
            "service_backend": "systemd",
            "commands": results,
            "runtime_status": "stopped",
        }
    command = [ip_command(), "link", "del", interface_name]
    if dry_run:
        return {"changed": True, "dry_run": True, "commands": [command], "runtime_status": "stopped"}
    result = _run_gre_link_command(command, config_dir, owner)
    return {"changed": result["returncode"] == 0, "delete": result, "runtime_status": "stopped"}


def stop_gre_interface(
    payload: dict[str, Any], dry_run: bool = False, use_service: bool = True, *, config_dir: str | None = None,
) -> dict[str, Any]:
    """改名部署可能被中途取消，确认新旧名称的归属后停止两处运行态。"""

    current = validate_interface_name(payload["interface_name"])
    old_name = payload.get("previous_interface_name")
    previous = validate_interface_name(old_name, "previous interface name") if old_name else None
    openwrt = use_service and openwrt_gre_available()
    if "requires_uci_backend" in payload and payload["requires_uci_backend"] is not openwrt:
        raise RuntimeError("GRE configuration backend changed after task creation")
    if not dry_run:
        _check_gre_instance(payload, config_dir)
    if previous and previous != current and not dry_run:
        if openwrt:
            snapshot = read_network(run_command, uci_command())
            for name in (current, previous):
                openwrt_gre_managed_sections(snapshot, name)
        else:
            require_managed_gre_device(previous, config_dir)

    def stop(name: str) -> dict[str, Any]:
        return _stop_one_gre(
            name, payload, dry_run=dry_run, use_service=use_service, config_dir=config_dir, openwrt=openwrt,
        )

    result = stop(current)
    if previous and previous != current:
        if not dry_run:
            _check_gre_instance(payload, config_dir)
        previous_stop = stop(previous)
        result["previous_stop"] = previous_stop
        result["changed"] = bool(result["changed"] or previous_stop["changed"])
    return result


def delete_gre_config(payload: dict[str, Any], config_dir: str | None = None, dry_run: bool = False) -> dict[str, Any]:
    """停止 GRE 接口并删除 Link42 管理的配置文件。"""

    interface_name = validate_interface_name(payload["interface_name"])
    previous_value = payload.get("previous_interface_name")
    previous = validate_interface_name(previous_value, "previous interface name") if previous_value else None
    openwrt = openwrt_gre_available()
    if "requires_uci_backend" in payload and payload["requires_uci_backend"] is not openwrt:
        raise RuntimeError("GRE configuration backend changed after task creation")
    delete_config = delete_openwrt_gre_config_file if openwrt else delete_gre_config_file
    stop_result = stop_gre_interface(payload, dry_run=dry_run, config_dir=config_dir)
    previous_stop = stop_result.pop("previous_stop", None)
    previous_config = None
    if not dry_run:
        _check_gre_instance(payload, config_dir)
    if previous and previous != interface_name:
        previous_config = delete_config(previous, config_dir, dry_run=dry_run)
        if not dry_run:
            _check_gre_instance(payload, config_dir)
    current_config = delete_config(interface_name, config_dir, dry_run=dry_run)
    return {
        **({"service_backend": "openwrt-uci"} if openwrt else {}),
        "changed": (
            bool(stop_result.get("changed"))
            or bool(current_config.get("deleted"))
            or bool(previous_stop and previous_stop.get("changed"))
            or bool(previous_config and previous_config.get("deleted"))
        ),
        "stop": stop_result,
        "config_path": current_config["config_path"],
        "deleted": current_config["deleted"],
        "previous_stop": previous_stop,
        "previous_config": previous_config,
        "runtime_status": "stopped",
    }


def gre_link_stdout_is_running(stdout: str) -> bool:
    """根据 ip link 输出判断 GRE 接口是否处于可用状态。"""

    if "state UP" in stdout:
        return True
    first_line = stdout.splitlines()[0] if stdout.splitlines() else ""
    match = None
    if "<" in first_line and ">" in first_line:
        match = first_line.split("<", 1)[1].split(">", 1)[0]
    if not match:
        return False
    flags = {flag.strip() for flag in match.split(",")}
    return "UP" in flags


def _gre_device_status(payload: dict[str, Any]) -> dict[str, Any]:
    """读取一个 GRE 接口的运行状态。"""

    interface_name = validate_interface_name(payload["interface_name"])
    if openwrt_gre_available():
        ifstatus = run_command(["ifstatus", interface_name], allow_failure=True)
        status_payload: dict[str, Any] = {}
        if ifstatus["returncode"] == 0:
            try:
                status_payload = json.loads(str(ifstatus.get("stdout") or "{}"))
            except json.JSONDecodeError:
                status_payload = {}
        outer_ip_version = gre_outer_ip_version(payload)
        device_name = openwrt_gre_device_name(interface_name, outer_ip_version)
        result = run_command([ip_command(), "link", "show", "dev", device_name], allow_failure=True)
        running = (isinstance(status_payload, dict) and status_payload.get("up") is True) or (
            result["returncode"] == 0 and gre_link_stdout_is_running(str(result.get("stdout") or ""))
        )
        known = result["returncode"] == 0 or interface_is_absent(result)
        return {
            "runtime_status": "running" if running else ("stopped" if known else "unknown"),
            "service_backend": "openwrt-uci",
            "ifstatus": ifstatus,
            "link": result,
        }
    result = run_command([ip_command(), "link", "show", "dev", interface_name], allow_failure=True)
    running = result["returncode"] == 0 and gre_link_stdout_is_running(str(result.get("stdout") or ""))
    known = result["returncode"] == 0 or interface_is_absent(result)
    return {
        "runtime_status": "running" if running else ("stopped" if known else "unknown"),
        "link": result,
    }


def gre_status(payload: dict[str, Any]) -> dict[str, Any]:
    """改名回退后旧隧道仍可能在线，只有两处都明确停用才报告 stopped。"""

    current = validate_interface_name(payload["interface_name"])
    old_name = payload.get("previous_interface_name")
    previous = validate_interface_name(old_name, "previous interface name") if old_name else None
    result = _gre_device_status(payload)
    if previous and previous != current and payload.get("previous_control_separate") is not True:
        other = {**payload, "interface_name": previous}
        if payload.get("previous_outer_ip_version") in (4, 6):
            other["outer_ip_version"] = payload["previous_outer_ip_version"]
        old_status = _gre_device_status(other)["runtime_status"]
        result["previous_status"] = {"interface_name": previous, "runtime_status": old_status}
        if old_status == "running":
            result["runtime_status"] = "running"
        elif old_status != "stopped" and result["runtime_status"] != "running":
            result["runtime_status"] = "unknown"
    return result
