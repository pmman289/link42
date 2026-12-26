from __future__ import annotations

from pathlib import Path
import re
import shutil
from typing import Any

from link42_common.agent_protocol import bounded_list_result
from link42_wireguard import parse_wg_quick

from ..openwrt_network import network_sections
from ..system import WIREGUARD_CONFIG_MAX_BYTES, run_command
from ..validation import read_existing_bytes, reject_symlink_components
from .base import AgentNodePlugin, AgentPluginContext


PORT_SCAN_MAX_RESULTS = 2000


class PortReadings(list[dict[str, Any]]):
    """保留逐项列表，同时区别没有监听记录和数据源不可用。"""

    partial: bool = False

    def include(self, source: list[dict[str, Any]]) -> None:
        self.extend(source)
        self.partial |= getattr(source, "partial", False)


class PortInventoryAgentPlugin(AgentNodePlugin):
    """扫描节点本机指定范围内的 TCP/UDP/WireGuard 端口占用。"""

    type = "port-inventory"
    capabilities = [
        "node_plugin",
        "node_plugin.port_inventory",
        "node_plugin.port_inventory.scan",
    ]
    actions = {"scan"}

    def detect(self, context: AgentPluginContext) -> dict[str, Any]:
        """检测是否存在可用于扫描端口占用的系统工具或配置目录。"""

        wireguard_config_dir = Path(context.config.wireguard_dir)
        return {
            "plugin_type": self.type,
            "available": bool(
                shutil.which("ss")
                or shutil.which("netstat")
                or shutil.which("wg")
                or shutil.which("uci")
                or wireguard_config_dir.exists()
            ),
        }

    def execute(self, action: str, payload: dict[str, Any], context: AgentPluginContext) -> dict[str, Any]:
        """执行端口范围扫描并返回端口占用列表。"""

        if action != "scan":
            raise ValueError(f"unsupported port inventory action: {action}")
        range_start = payload.get("range_start")
        range_end = payload.get("range_end")
        if type(range_start) is not int or type(range_end) is not int or not 1 <= range_start <= range_end <= 65535:
            raise ValueError("invalid port range")
        ports = scan_ports(range_start, range_end, context.config.wireguard_dir)
        return bounded_list_result(
            "ports", ports, flag="truncated", max_items=PORT_SCAN_MAX_RESULTS,
            metadata={
                "plugin_type": self.type, "action": action,
                "range_start": range_start, "range_end": range_end,
                "partial": getattr(ports, "partial", False),
            },
        )


def scan_ports(range_start: int, range_end: int, wireguard_dir: str) -> PortReadings:
    """同一协议、端口和来源只列一次，保留不同配置来源便于排查。"""

    entries = PortReadings()
    entries.include(scan_socket_listeners(range_start, range_end))
    entries.include(scan_wireguard_ports(range_start, range_end, wireguard_dir))
    unique: dict[tuple[int, str, str], dict[str, Any]] = {}
    for entry in entries:
        key = entry["port"], entry["protocol"], entry["detected_source"]
        if key not in unique or not unique[key]["detected_process"]:
            unique[key] = entry
    entries[:] = [unique[key] for key in sorted(unique)]
    return entries


def _reading(protocol: str, port: int, source: str, process: str | None, pid: str | None) -> dict[str, Any]:
    return {
        "protocol": protocol,
        "port": port,
        "purpose": "",
        "source": "scan",
        "detected_process": process[:255] if process else None,
        "detected_pid": pid,
        "detected_source": source[:255],
    }


def _complete_lines(result: dict[str, Any]) -> str:
    """命令输出达到上限时，末尾不完整的端口数字不能作为独立记录。"""

    output = str(result.get("stdout") or "")
    return output.rpartition("\n")[0] if result.get("truncated") else output


def scan_socket_listeners(range_start: int, range_end: int) -> PortReadings:
    """读取本机监听表。首选工具失败时尝试备用工具，绝不发起网络连接。"""

    readings = PortReadings()
    readings.partial = True
    for command, parser in (
        (["ss", "-H", "-lntup"], parse_ss_output),
        (["netstat", "-lntup"], parse_netstat_output),
    ):
        if not shutil.which(command[0]):
            continue
        result = run_command(command, allow_failure=True)
        if result["returncode"] == 0:
            entries = parser(_complete_lines(result), range_start, range_end)
            entries.partial |= bool(result.get("truncated"))
            if not entries.partial:
                return entries
            readings.include(entries)
    return readings


def parse_ss_output(output: str, range_start: int, range_end: int) -> PortReadings:
    """只识别本地地址列，避免误读对端端口和进程名中的数字。"""

    entries = PortReadings()
    for line in output.splitlines():
        parts = line.split()
        protocol = protocol_from_token(parts[0]) if parts else None
        if not protocol:
            continue
        port = port_from_address(parts[4]) if len(parts) >= 6 else None
        if port is None:
            entries.partial = True
        elif range_start <= port <= range_end:
            entries.append(_reading(protocol, port, "socket", *parse_process_info(line)))
    return entries


def parse_netstat_output(output: str, range_start: int, range_end: int) -> PortReadings:
    """兼容 IPv4、IPv6 和无进程信息的 BusyBox 输出。"""

    entries = PortReadings()
    for line in output.splitlines():
        parts = line.split()
        protocol = protocol_from_token(parts[0]) if parts else None
        if not protocol:
            continue
        port = port_from_address(parts[3]) if len(parts) >= 4 else None
        if port is None:
            entries.partial = True
        elif range_start <= port <= range_end:
            match = re.fullmatch(r"([0-9]{1,10})/(.+)", parts[-1])
            pid, process = match.groups() if match else (None, None)
            entries.append(_reading(protocol, port, "socket", process, pid))
    return entries


def scan_wireguard_ports(range_start: int, range_end: int, wireguard_dir: str) -> PortReadings:
    """合并运行态、wg-quick 文件和 OpenWrt UCI 的本机监听端口。"""

    entries = PortReadings()
    entries.include(scan_wg_show_ports(range_start, range_end))
    entries.include(scan_wg_quick_config_ports(range_start, range_end, wireguard_dir))
    entries.include(scan_openwrt_uci_wireguard_ports(range_start, range_end))
    return entries


def scan_wg_show_ports(range_start: int, range_end: int) -> PortReadings:
    """从 wg 的只读监听端口输出识别运行态。"""

    entries = PortReadings()
    if not shutil.which("wg"):
        return entries
    result = run_command(["wg", "show", "all", "listen-port"], allow_failure=True)
    entries.partial = result["returncode"] != 0 or bool(result.get("truncated"))
    if result["returncode"] != 0:
        return entries
    for line in _complete_lines(result).splitlines():
        parts = line.split()
        if not parts:
            continue
        port = _port_number(parts[1]) if len(parts) == 2 else None
        if port is None:
            entries.partial = True
        elif range_start <= port <= range_end:
            entries.append(_reading("UDP", port, f"wg:{parts[0]}", "wireguard", None))
    return entries


def scan_wg_quick_config_ports(range_start: int, range_end: int, wireguard_dir: str) -> PortReadings:
    """复用导入解析器，只读取受管目录中 Interface 节的 ListenPort。"""

    entries = PortReadings()
    root = Path(wireguard_dir)
    try:
        reject_symlink_components(root)
        paths = sorted(path for path in root.iterdir() if path.suffix == ".conf")
    except FileNotFoundError:
        return entries
    except (OSError, ValueError):
        entries.partial = True
        return entries
    for path in paths:
        try:
            data = read_existing_bytes(path, max_bytes=WIREGUARD_CONFIG_MAX_BYTES)
            parsed = parse_wg_quick(data.decode("utf-8"), name=path.stem)
        except (OSError, ValueError):
            entries.partial = True
            continue
        port = parsed.listen_port
        if any("ListenPort" in warning for warning in parsed.warnings) or (port is not None and not 0 <= port <= 65535):
            entries.partial = True
        if port is not None and range_start <= port <= range_end:
            entries.append(_reading("UDP", port, str(path), "wireguard", None))
    return entries


def scan_openwrt_uci_wireguard_ports(range_start: int, range_end: int) -> PortReadings:
    """仅识别类型和协议均匹配的命名或匿名 UCI 接口。"""

    entries = PortReadings()
    if not shutil.which("uci"):
        return entries
    result = run_command(["uci", "show", "network"], allow_failure=True)
    entries.partial = result["returncode"] != 0 or bool(result.get("truncated"))
    if result["returncode"] != 0:
        return entries
    sections = network_sections(_complete_lines(result))
    for name, fields in sections.items():
        if fields.get("") != "interface" or fields.get("proto") != "wireguard" or "listen_port" not in fields:
            continue
        port = _port_number(fields["listen_port"])
        if port is None:
            entries.partial = True
        elif range_start <= port <= range_end:
            entries.append(_reading("UDP", port, f"uci:network.{name}.listen_port", "wireguard", None))
    return entries


def protocol_from_token(token: str) -> str | None:
    protocol = token.lower()
    if protocol in {"tcp", "tcp4", "tcp6"}:
        return "TCP"
    if protocol in {"udp", "udp4", "udp6"}:
        return "UDP"
    return None


def _port_number(candidate: str) -> int | None:
    if not 1 <= len(candidate) <= 5 or not candidate.isascii() or not candidate.isdecimal():
        return None
    port = int(candidate)
    return port if port <= 65535 else None


def port_from_address(value: str) -> int | None:
    """从 address:port、IPv6 区域地址或通配地址末尾解析端口。"""

    address, sep, port = value.strip().strip(",").rpartition(":")
    return _port_number(port) if sep and address else None


def parse_process_info(line: str) -> tuple[str | None, str | None]:
    process = re.search(r'users:\(\("([^"]+)"', line)
    pid = re.search(r"(?:,|\s)pid=([0-9]{1,10})\b", line)
    return (process.group(1) if process else None, pid.group(1) if pid else None)
