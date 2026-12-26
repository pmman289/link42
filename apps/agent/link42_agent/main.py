from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from functools import partial
import json
import logging
import os
import shutil
import sys
import threading
import time
import traceback
from typing import Any, Union

from link42_common.agent_protocol import AGENT_MONITOR_BATCH_LIMIT, AGENT_MUTATING_TASKS
from link42_common.connection_types import (
    GRE_START_WITH_CONFIG, WIREGUARD_FILE_GUARD, WIREGUARD_SAFE_RENAME, WIREGUARD_UCI_GUARD,
)
from link42_common.diagnostics import (
    redact_diagnostics,
    scrub_text_for_log,
    summarize_task_payload,
    summarize_task_result,
)
from link42_common.time import utc_now
from link42_common.version import AGENT_VERSION

from .client import AgentClient, AgentConnectionError, AgentHttpError
from .config import AgentConfig, load_config_from_env
from .gre import (
    gre_ipv6_runtime_supported,
    gre_runtime_supported,
    openwrt_gre_ipv6_supported,
    openwrt_gre_supported,
    refresh_gre_probes,
    start_gre_from_config,
    stop_gre_interface,
)
from .link_monitor import probe_latency, sanitize_error
from .middleware import mimic_official_release_codename_supported
from .plugins import node_plugin_capabilities
from .protocol import prepare_tasks
from .runtime import backoff_seconds, heartbeat_interval_seconds, shutdown_event, sleep_with_jitter
from .system import (
    get_agent_platform,
    get_hostname,
    kernel_newer_than,
    get_service_manager_name,
)
from .task_handlers import execute_registered_task
from .upgrade import read_upgrade_receipt


LOGGER_NAME = "link42.agent"
logger = logging.getLogger(LOGGER_NAME)
IDLE_DEBUG_LOG_INTERVAL_SECONDS = 60.0
# Platform discovery invokes several helpers (including dkms/systemctl on
# mimic hosts). Repeating it every minute causes avoidable CPU spikes and can
# overlap with a slow helper; capabilities are still refreshed after upgrades
# via reset_snapshot_cache().
SNAPSHOT_CACHE_TTL_SECONDS = 300.0
SNAPSHOT_LOG_PLATFORM_KEYS = [
    "os",
    "arch",
    "service_manager",
    "kernel_version",
    "distro_id",
    "distro_codename",
    "has_mimic",
    "mimic_runtime_ready",
]


@dataclass(frozen=True)
class AgentSnapshot:
    """保存一轮 Agent 请求复用的平台和能力快照。"""

    capabilities: list[str]
    platform: dict[str, Any]


@dataclass
class AgentLogState:
    """记录上一次日志状态，用于降低 DEBUG 下的重复输出。"""

    snapshot_signature: tuple[Any, ...] | None = None
    last_idle_debug_at: float = 0.0


_snapshot_cache_lock = threading.Lock()
_snapshot_cache: tuple[float, AgentSnapshot, Any] | None = None


def build_capabilities(platform_info: dict[str, Any] | None = None) -> list[str]:
    """返回当前 Agent 支持的任务能力。"""

    if platform_info is None:
        platform_info = get_agent_platform()
    service_manager = str(platform_info.get("service_manager") or get_service_manager_name())
    capabilities = ["link.monitor", f"service:{service_manager}"]
    if service_manager != "unsupported":
        capabilities.insert(0, "wireguard")
        capabilities.append(WIREGUARD_SAFE_RENAME)
        capabilities.append(WIREGUARD_UCI_GUARD if service_manager == "openwrt-uci" else WIREGUARD_FILE_GUARD)
    if shutil.which("birdc"):
        capabilities.extend([
            "bird",
            "looking_glass.bird.route_lookup",
            "looking_glass.bird.routes_by_origin_as",
            "looking_glass.bird.protocols",
        ])
    if shutil.which("ping"):
        capabilities.append("looking_glass.ping")
    if shutil.which("traceroute"):
        capabilities.append("looking_glass.traceroute")
    if service_manager not in {"unsupported", "openwrt-uci"} and shutil.which("wg-quick"):
        capabilities.append("wg_quick_import")
    if service_manager == "openwrt-uci" and openwrt_gre_supported():
        capabilities.extend([
            "gre",
            "gre.openwrt-uci",
        ])
        if openwrt_gre_ipv6_supported():
            capabilities.extend(["gre.ipv6", "gre.ipv6.encaplimit"])
    elif service_manager != "openwrt-uci" and gre_runtime_supported():
        capabilities.extend([
            "gre",
            "gre.iproute2",
        ])
        if gre_ipv6_runtime_supported():
            capabilities.extend(["gre.ipv6", "gre.ipv6.encaplimit"])
    if "gre" in capabilities:
        capabilities.append(GRE_START_WITH_CONFIG)
    if service_manager in ["systemd", "openwrt-uci"]:
        capabilities.extend([
            "middleware",
            "middleware.install",
            "middleware.udp2raw",
            "middleware.udp2raw.icmp",
        ])
    scheduler = platform_info.get("has_systemd_run")
    if service_manager == "systemd" and scheduler is None:
        scheduler = bool(shutil.which("systemd-run"))
    if service_manager == "openwrt-uci" or (
        service_manager == "systemd"
        and platform_info.get("libc") != "musl"
        and platform_info.get("distro_id") != "alpine"
        and scheduler is True
    ):
        capabilities.append("agent.self_upgrade")
    if service_manager == "systemd":
        capabilities.extend([
            "middleware.udp2raw.systemd",
        ])
        if mimic_installable(platform_info):
            capabilities.append("middleware.install.mimic")
        if mimic_runtime_supported(platform_info) and platform_info.get("has_mimic"):
            capabilities.append("middleware.mimic")
    if service_manager == "openwrt-uci":
        capabilities.append("middleware.udp2raw.openwrt-procd")
    capabilities.extend(node_plugin_capabilities(platform=platform_info))
    return capabilities


def collect_agent_snapshot() -> AgentSnapshot:
    """采集当前平台信息，并基于同一份信息生成能力列表。"""

    refresh_gre_probes()
    platform = get_agent_platform()
    if platform.get("service_manager") == "systemd":
        platform["has_systemd_run"] = bool(shutil.which("systemd-run"))
    capabilities = build_capabilities(platform)
    return AgentSnapshot(capabilities=capabilities, platform=platform)


def cached_agent_snapshot() -> AgentSnapshot:
    """在短时间内复用平台探测结果，避免每轮重复运行系统命令。"""

    global _snapshot_cache
    now = time.monotonic()
    collector = collect_agent_snapshot
    with _snapshot_cache_lock:
        if (
            _snapshot_cache is not None
            and _snapshot_cache[2] is collector
            and now - _snapshot_cache[0] < SNAPSHOT_CACHE_TTL_SECONDS
        ):
            return _snapshot_cache[1]
    snapshot = collector()
    with _snapshot_cache_lock:
        _snapshot_cache = (time.monotonic(), snapshot, collector)
    return snapshot


def reset_snapshot_cache() -> None:
    """让自升级或测试在下一轮重新采集平台状态。"""

    global _snapshot_cache
    with _snapshot_cache_lock:
        _snapshot_cache = None


def snapshot_log_signature(snapshot: AgentSnapshot) -> tuple[Any, ...]:
    """生成平台和能力签名，只有发生变化时才重复输出详情。"""

    platform_part = tuple((key, snapshot.platform.get(key)) for key in SNAPSHOT_LOG_PLATFORM_KEYS)
    return (tuple(snapshot.capabilities), platform_part)


def log_snapshot_if_changed(snapshot: AgentSnapshot, log_state: AgentLogState) -> None:
    """在平台或能力变化时输出一次 DEBUG 详情。"""

    signature = snapshot_log_signature(snapshot)
    if signature == log_state.snapshot_signature:
        return
    platform_summary = {key: snapshot.platform.get(key) for key in SNAPSHOT_LOG_PLATFORM_KEYS}
    logger.debug(
        "Agent 平台能力快照更新 capabilities=%s platform=%s",
        snapshot.capabilities,
        platform_summary,
    )
    log_state.snapshot_signature = signature


def log_idle_cycle(log_state: AgentLogState | None) -> None:
    """节流输出空闲轮询日志，避免 DEBUG 下每秒刷屏。"""

    if log_state is None:
        return
    now = time.monotonic()
    if now - log_state.last_idle_debug_at < IDLE_DEBUG_LOG_INTERVAL_SECONDS:
        return
    logger.debug("Agent 空闲：本轮没有待执行任务")
    log_state.last_idle_debug_at = now


def truncate_task_error(value: object, max_bytes: int = 64 * 1024) -> str:
    """截断异常文本，确保失败结果仍能通过主控的 JSON 大小限制。"""

    if max_bytes <= 0:
        return ""
    # 截取至多 max_bytes + 1 个字符再做清洗，避免超长 stderr 反复编码。
    text = redact_diagnostics(value, max_bytes + 1)
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return encoded.decode("utf-8")
    marker = b"\n...[truncated by agent]"[:max_bytes]
    head = encoded[:max_bytes - len(marker)].decode("utf-8", errors="ignore")
    return head + marker.decode("ascii")


def task_traceback(exc: Exception) -> str:
    """只返回堆栈位置和异常类型，错误正文单独脱敏，不附带源代码或局部变量。"""

    frames = traceback.extract_tb(exc.__traceback__, limit=-32)
    lines = [f"{frame.filename}:{frame.lineno} in {frame.name}" for frame in frames]
    return truncate_task_error("\n".join([*lines, type(exc).__name__]))


def configure_logging(level_name: str) -> None:
    """配置 Agent 日志输出到标准输出，便于 systemd、Docker 和 OpenRC 采集。"""

    level = getattr(logging, str(level_name or "INFO").upper(), logging.INFO)
    root_logger = logging.getLogger("link42")
    existing_handler = next(
        (handler for handler in root_logger.handlers if handler.name == "link42.agent.stdout"),
        None,
    )
    if isinstance(existing_handler, logging.StreamHandler):
        try:
            existing_handler.setStream(sys.stdout)
        except ValueError:
            root_logger.removeHandler(existing_handler)
            existing_handler.close()
            existing_handler = None
    if not isinstance(existing_handler, logging.StreamHandler):
        handler = logging.StreamHandler(sys.stdout)
        handler.set_name("link42.agent.stdout")
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
        root_logger.addHandler(handler)
    root_logger.setLevel(level)
    root_logger.propagate = False


def run_gre_service_command(argv: list[str]) -> bool:
    """处理 link42-gre@.service 调用的轻量 GRE 子命令。"""

    if len(argv) < 2 or argv[1] not in ("gre-start", "gre-stop"):
        return False
    if len(argv) != 3:
        raise ValueError("GRE service command requires exactly one interface name")
    configure_logging(os.getenv("LINK42_LOG_LEVEL", "INFO"))
    config_dir = os.getenv("LINK42_GRE_DIR")
    if argv[1] == "gre-start":
        result = start_gre_from_config(argv[2], config_dir)
    else:
        result = stop_gre_interface({"interface_name": argv[2]}, use_service=False, config_dir=config_dir)
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    return True


def summarize_task(task: dict[str, Any]) -> dict[str, Any]:
    """生成不包含配置正文和密钥的任务日志摘要。"""

    return {
        "id": task.get("id"),
        "type": task.get("type"),
        "payload": summarize_task_payload(task.get("payload")),
    }


def mimic_installable(platform_info: dict[str, Any]) -> bool:
    """判断当前节点环境是否允许安装 mimic。"""

    arch = str(platform_info.get("arch") or "").lower()
    distro_id = str(platform_info.get("distro_id") or "").lower()
    distro_codename = str(platform_info.get("distro_codename") or "").lower()
    return (
        mimic_runtime_supported(platform_info)
        and distro_id in {"debian", "ubuntu"}
        and mimic_official_release_codename_supported(distro_codename)
        and arch in {"x86_64", "amd64", "aarch64", "arm64"}
        and bool(shutil.which("dpkg"))
        and bool(shutil.which("apt-get"))
    )


def mimic_runtime_supported(platform_info: dict[str, Any]) -> bool:
    """判断当前节点环境是否允许运行已安装的 mimic。"""

    arch = str(platform_info.get("arch") or "").lower()
    return (
        not platform_info.get("is_openwrt")
        and str(platform_info.get("os") or "linux").lower() == "linux"
        and str(platform_info.get("service_manager") or "") == "systemd"
        and kernel_newer_than(str(platform_info.get("kernel_version") or ""), 6, 1)
        and arch in {"x86_64", "amd64", "aarch64", "arm64"}
    )


def execute_task(task: dict[str, Any], config: AgentConfig) -> dict[str, Any]:
    """根据任务类型执行本机操作。"""

    task_type = task["type"]
    payload = task.get("payload", {})
    if not isinstance(payload, dict):
        raise ValueError("agent task payload must be an object")
    return execute_registered_task(task_type, payload, config)


def current_upgrade_snapshot(snapshot: AgentSnapshot) -> AgentSnapshot:
    """重启脚本在新进程启动数秒后写最终状态，长轮询和心跳都不能复用旧回执。"""

    receipt = read_upgrade_receipt()
    if receipt == snapshot.platform.get("agent_upgrade"):
        return snapshot
    platform = snapshot.platform.copy()
    if receipt:
        platform["agent_upgrade"] = receipt
    else:
        platform.pop("agent_upgrade", None)
    return AgentSnapshot(snapshot.capabilities, platform)


def send_heartbeat(client: AgentClient, snapshot: AgentSnapshot) -> None:
    """空闲或执行长任务时通过同一客户端更新心跳。"""

    client.heartbeat(snapshot.capabilities, current_upgrade_snapshot(snapshot).platform)


def start_background_heartbeat(
    client: AgentClient,
    snapshot: AgentSnapshot,
    interval_seconds: float,
) -> tuple[threading.Event, threading.Thread]:
    """启动后台心跳线程，避免长任务期间节点被判离线。"""

    stop_event = threading.Event()

    def loop() -> None:
        """按固定间隔发送心跳直到主线程通知停止。"""

        while not stop_event.wait(interval_seconds):
            try:
                send_heartbeat(client, snapshot)
            except Exception as exc:  # noqa: BLE001
                # 心跳失败不应中断正在执行的任务，下一轮继续尝试。
                logger.warning("长任务后台心跳失败 error=%s", scrub_text_for_log(exc))

    thread = threading.Thread(target=loop, name="link42-agent-heartbeat", daemon=True)
    thread.start()
    return stop_event, thread


def link_monitor_worker_count(total: int) -> int:
    """计算链路监测并发数，默认最多 8 个探测同时执行。"""

    if total <= 0:
        return 0
    try:
        configured = int(os.getenv("LINK42_LINK_MONITOR_WORKERS", "8"))
    except ValueError:
        configured = 8
    return max(1, min(total, configured, AGENT_MONITOR_BATCH_LIMIT))


def probe_single_link_monitor(monitor: dict[str, Any]) -> dict[str, Any]:
    """探测单个链路监测目标并带上 monitor_id。"""

    probe = probe_latency(monitor["target_host"], float(monitor.get("timeout_seconds") or 2))
    return {**probe, "monitor_id": monitor["id"], "target_host": monitor["target_host"]}


def failed_link_monitor_result(monitor: dict[str, Any], exc: BaseException) -> dict[str, Any]:
    """把链路探测异常转换成可上报的失败样本。"""

    return {
        "monitor_id": monitor["id"],
        "target_host": monitor["target_host"],
        "checked_at": utc_now().isoformat(),
        "success": False,
        "latency_ms": None,
        "error": sanitize_error(exc),
    }


def probe_link_monitors(monitors: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """并发执行链路监测，避免多个 ping 目标串行阻塞整轮 Agent。"""

    if not monitors:
        return []
    results: list[dict[str, Any] | None] = [None] * len(monitors)
    worker_count = link_monitor_worker_count(len(monitors))
    with ThreadPoolExecutor(max_workers=worker_count) as executor:
        futures = {
            executor.submit(probe_single_link_monitor, monitor): (index, monitor)
            for index, monitor in enumerate(monitors)
        }
        for future in as_completed(futures):
            index, monitor = futures[future]
            try:
                results[index] = future.result()
            except Exception as exc:  # noqa: BLE001
                results[index] = failed_link_monitor_result(monitor, exc)
    return [item for item in results if item is not None]


def submit_result(client: AgentClient, task_id: int, status: str, result: dict[str, Any]) -> None:
    """传输失败由客户端保留待重传结果，不把本机成功误报为失败。"""

    try:
        client.report_task(task_id, status, result)
        logger.debug("任务结果已上报 task_id=%s status=%s", task_id, status)
    except Exception as exc:
        logger.warning("任务结果上报失败 task_id=%s status=%s error=%s", task_id, status, scrub_text_for_log(exc))


def execute_and_report_task(client: AgentClient, config: AgentConfig, task: dict[str, Any]) -> bool:
    """顺序执行并单独上报每个任务。已安排升级时返回 True，结束本轮领取。"""

    task_id = task["id"]
    task_type = task["type"]
    started_at = time.monotonic()
    logger.info("开始执行任务 task_id=%s task_type=%s summary=%s", task_id, task_type, summarize_task(task))
    try:
        result = execute_task(task, config)
        if config.dry_run and task_type in AGENT_MUTATING_TASKS:
            # 旧协议的 succeeded 会放行依赖、把连接标为已部署，甚至完成删除。
            # 不回传预览中的配置正文、密钥或模拟出来的运行状态。
            status = "failed"
            result = {
                "dry_run": True, "changed": False, "error_code": "dry_run",
                "error": "节点启用了演练模式，未执行实际变更",
            }
        elif task_type in {"node_plugin.bird.apply", "node_plugin.bird.apply_many"} and result.get("applied") is False:
            # 校验和重载失败会正常返回恢复结果，保留命令输出及恢复状态供控制端诊断。
            status = "failed"
            result = {**result, "error": result.get("error") or "BIRD configuration was not applied"}
        else:
            status = "succeeded"
        if status == "succeeded" and task_type in {"agent.self_upgrade", "middleware.install"}:
            reset_snapshot_cache()
        logger.info(
            "任务执行完成 task_id=%s task_type=%s status=%s duration=%.2fs result=%s",
            task_id,
            task_type,
            status,
            time.monotonic() - started_at,
            summarize_task_result(result),
        )
    except Exception as exc:  # noqa: BLE001
        # Agent 不能因为单个任务失败而退出；失败信息上报后继续处理后续任务。
        logger.error(
            "任务执行失败 task_id=%s task_type=%s duration=%.2fs error=%s",
            task_id,
            task_type,
            time.monotonic() - started_at,
            scrub_text_for_log(exc),
        )
        status = "failed"
        result = {
            "error": truncate_task_error(exc),
            "traceback": task_traceback(exc),
        }
    submit_result(client, task_id, status, result)
    return status == "succeeded" and task_type == "agent.self_upgrade"


def run_claimed_tasks(client: AgentClient, config: AgentConfig, tasks: list[dict[str, Any]]) -> bool:
    """隔离异常条目。兼容旧主控混合批次，回报积压时不能重启节点服务。"""

    batch = prepare_tasks(tasks)
    if batch.missing_id:
        logger.warning("无法识别任务 ID，已跳过 count=%d", batch.missing_id)
    for task_id, issue in batch.rejected.items():
        logger.warning("拒绝异常任务 task_id=%s reason=%s", task_id, issue)
        submit_result(client, task_id, "failed", {"error_code": "invalid_task", "error": issue})
    upgrades = sum(task["type"] == "agent.self_upgrade" for task in batch.accepted)
    for task in batch.accepted:
        if task["type"] == "agent.self_upgrade" and (upgrades > 1 or getattr(client, "pending_task_reports", None)):
            submit_result(client, task["id"], "failed", {
                "error_code": "upgrade_busy", "error": "本批次存在多个升级任务或尚未确认的任务结果，请稍后重试",
            })
            continue
        if execute_and_report_task(client, config, task):
            return True
    return False


def run_monitors(client: AgentClient, monitors: list[dict[str, Any]]) -> None:
    """探测并上报当前批次的监测结果。"""

    logger.debug("开始执行链路监测 count=%d monitor_ids=%s", len(monitors), [item.get("id") for item in monitors])
    monitor_results = probe_link_monitors(monitors)
    if monitor_results:
        client.report_link_monitor_results(monitor_results)
        failed_count = sum(1 for item in monitor_results if not item.get("success"))
        log_method = logger.warning if failed_count else logger.debug
        log_method(
            "链路监测结果已上报 count=%d failed=%d monitor_ids=%s",
            len(monitor_results),
            failed_count,
            [item.get("monitor_id") for item in monitor_results],
        )


def run_once(
    client: AgentClient,
    config: Union[AgentConfig, str],
    snapshot: AgentSnapshot | None = None,
    log_state: AgentLogState | None = None,
    *,
    stop: threading.Event | None = None,
) -> None:
    """轮询时刷新在线状态，长任务期间由后台线程补发心跳。"""

    if isinstance(config, str):
        config = AgentConfig(server_url="", node_id=0, token="", wireguard_dir=config)
    # 主循环负责 TTL 缓存；直接调用 run_once（例如单轮任务和测试）应
    # 重新采集，避免复用进程内其他调用留下的平台快照。
    snapshot = snapshot or collect_agent_snapshot()
    # 空闲轮询由主控直接刷新心跳。只有重试积压、执行任务或探测时需要额外线程。
    heartbeat = None

    def keep_online() -> None:
        nonlocal heartbeat
        if heartbeat is None:
            heartbeat = start_background_heartbeat(client, snapshot, heartbeat_interval_seconds(config))

    try:
        if getattr(client, "pending_task_reports", None):
            keep_online()
            client.retry_task_reports()
        if stop is not None and stop.is_set():
            return
        if getattr(client, "pending_task_reports", None):
            send_heartbeat(client, snapshot)
            tasks = []
        else:
            tasks = client.poll_tasks(capabilities=snapshot.capabilities, platform=snapshot.platform)
        if tasks:
            keep_online()
            logger.info("拉取到 %d 个待执行任务", len(tasks))
            if run_claimed_tasks(client, config, tasks):
                return
        else:
            log_idle_cycle(log_state)
        if stop is not None and stop.is_set():
            return
        if hasattr(client, "poll_link_monitors") and hasattr(client, "report_link_monitor_results"):
            monitors = client.poll_link_monitors(snapshot.capabilities, snapshot.platform)
            if monitors:
                keep_online()
                run_monitors(client, monitors)
    finally:
        if heartbeat is not None:
            stop_event, thread = heartbeat
            stop_event.set()
            thread.join(timeout=min(10.0, config.heartbeat_timeout + 0.5))


def main() -> None:
    """Agent 命令行入口，持续轮询中心 API。"""

    if run_gre_service_command(sys.argv):
        return

    if "--version" in sys.argv or "version" in sys.argv[1:]:
        print(AGENT_VERSION)
        return

    config = load_config_from_env()
    configure_logging(config.log_level)
    logger.info(
        "Link42 Agent 启动 version=%s node_id=%s server_url=%s poll_interval=%ss wireguard_dir=%s dry_run=%s log_level=%s",
        AGENT_VERSION,
        config.node_id,
        config.server_url,
        config.poll_interval,
        config.wireguard_dir,
        config.dry_run,
        config.log_level,
    )
    with shutdown_event() as stop:
        run_agent(config, stop)


def log_loop_failure(exc: Exception, retry_delay: float) -> None:
    """区分配置、传输与本机错误；只记录有界脱敏诊断。"""

    if isinstance(exc, AgentConnectionError):
        logger.error(
            "%s；请检查 LINK42_SERVER_URL、DNS 和网络连接，Agent 将在 %s 秒后重试",
            scrub_text_for_log(exc), retry_delay,
        )
    elif isinstance(exc, AgentHttpError):
        if exc.status_code == 401:
            logger.error(
                "agent authentication failed: invalid node id or token; "
                "rotate/copy a fresh deployment command from the controller"
            )
        elif exc.status_code == 403:
            logger.error(
                "主控或前置 CDN/WAF 拒绝了 Agent 请求（HTTP 403）；"
                "请检查是否对 /api/agent/* 启用了浏览器质询或访问限制 path=%s response=%s",
                exc.path, scrub_text_for_log(exc.body, limit=200),
            )
        else:
            logger.warning(
                "Agent API 请求失败 status=%s path=%s body=%s", exc.status_code, exc.path, scrub_text_for_log(exc.body),
            )
    else:
        logger.error("Agent 主循环异常，等待下一轮重试 error=%s stack=%s", scrub_text_for_log(exc), task_traceback(exc))


def run_agent(config: AgentConfig, stop: threading.Event) -> None:
    """在进程生命周期复用客户端。停止时不再领取，最后重试未确认的任务结果。"""

    log_state = AgentLogState()
    client: AgentClient | None = None
    registered: tuple[str, tuple[str, ...]] | None = None
    failures = 0
    try:
        while not stop.is_set():
            try:
                if client is None:
                    client = AgentClient(config)
                snapshot = current_upgrade_snapshot(cached_agent_snapshot())
                hostname = get_hostname()
                identity = (hostname, tuple(snapshot.capabilities))
                if registered != identity or failures:
                    client.register(hostname, snapshot.capabilities, snapshot.platform)
                    registered = identity
                log_snapshot_if_changed(snapshot, log_state)
                run_once(client, config, snapshot, log_state, stop=stop)
                failures = 0
            except Exception as exc:
                failures += 1
                log_loop_failure(exc, backoff_seconds(config.poll_interval, failures))
            if stop.is_set():
                break
            sleep_with_jitter(
                backoff_seconds(config.poll_interval, failures),
                config.poll_jitter,
                stop=stop,
                heartbeat=partial(send_heartbeat, client, snapshot) if not failures and client is not None else None,
            )
    finally:
        if client is not None:
            try:
                if stop.is_set() and getattr(client, "pending_task_reports", None):
                    client.retry_task_reports()
                    if client.pending_task_reports:
                        logger.error("Agent 退出时仍有未确认结果 task_ids=%s", list(client.pending_task_reports))
            finally:
                close = getattr(client, "close", None)
                if close:
                    close()


if __name__ == "__main__":
    main()
