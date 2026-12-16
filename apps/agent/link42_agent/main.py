from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime
import inspect
import json
import logging
import os
import random
import re
import sys
import threading
import time
import traceback
import shutil
from typing import Any, Union

from link42_common.version import AGENT_VERSION

from .client import AgentClient, AgentConnectionError, AgentHttpError
from .config import AgentConfig, MIN_POLL_INTERVAL_SECONDS
from .config import load_config_from_env
from .gre import (
    gre_ipv6_runtime_supported,
    gre_runtime_supported,
    openwrt_gre_ipv6_supported,
    openwrt_gre_supported,
    start_gre_from_config,
)
from .link_monitor import probe_latency, sanitize_error
from .middleware import mimic_official_release_codename_supported
from .plugins import node_plugin_capabilities
from .system import (
    get_agent_platform,
    get_hostname,
    kernel_newer_than,
    get_service_manager_name,
)
from .task_handlers import execute_registered_task


LOGGER_NAME = "link42.agent"
logger = logging.getLogger(LOGGER_NAME)
IDLE_DEBUG_LOG_INTERVAL_SECONDS = 60.0
# Platform discovery invokes several helpers (including dkms/systemctl on
# mimic hosts). Repeating it every minute causes avoidable CPU spikes and can
# overlap with a slow helper; capabilities are still refreshed after upgrades
# via reset_snapshot_cache().
SNAPSHOT_CACHE_TTL_SECONDS = 300.0
MAX_RETRY_BACKOFF_SECONDS = 30.0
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
    capabilities = [
        "wireguard",
        "link.monitor",
        f"service:{service_manager}",
    ]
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
    if service_manager != "openwrt-uci":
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
    if service_manager in ["systemd", "openwrt-uci"]:
        capabilities.extend([
            "middleware",
            "middleware.install",
            "middleware.udp2raw",
            "middleware.udp2raw.icmp",
        ])
    if service_manager in {"systemd", "openwrt-uci"}:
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

    platform = get_agent_platform()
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

    text_value = str(value)
    encoded = text_value.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return text_value
    marker = "\n...[truncated by agent]"
    marker_bytes = marker.encode("utf-8")
    head = encoded[: max_bytes - len(marker_bytes)].decode("utf-8", errors="ignore")
    return head + marker


def configure_logging(level_name: str) -> None:
    """配置 Agent 日志输出到标准输出，便于 systemd、Docker 和 OpenRC 采集。"""

    level = getattr(logging, str(level_name or "INFO").upper(), logging.INFO)
    root_logger = logging.getLogger("link42")
    existing_handler = next(
        (handler for handler in root_logger.handlers if getattr(handler, "_link42_handler", False)),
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
        handler._link42_handler = True  # type: ignore[attr-defined]
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
        root_logger.addHandler(handler)
    root_logger.setLevel(level)
    root_logger.propagate = False


def run_gre_service_command(argv: list[str]) -> bool:
    """处理 link42-gre@.service 调用的轻量 GRE 子命令。"""

    if len(argv) < 3 or argv[1] != "gre-start":
        return False
    configure_logging(os.getenv("LINK42_LOG_LEVEL", "INFO"))
    result = start_gre_from_config(argv[2], os.getenv("LINK42_GRE_DIR"))
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    return True


def summarize_task(task: dict[str, Any]) -> dict[str, Any]:
    """生成不包含配置正文和密钥的任务日志摘要。"""

    payload = task.get("payload")
    if not isinstance(payload, dict):
        payload = {}
    safe_payload_keys = [
        "node_id",
        "interface_id",
        "interface_name",
        "plugin",
        "mode",
        "instance",
        "depends_on_task_id",
        "ip",
        "target",
        "count",
        "max_hops",
        "command_timeout_seconds",
        "output_limit_bytes",
    ]
    return {
        "id": task.get("id"),
        "type": task.get("type"),
        "payload": {key: payload.get(key) for key in safe_payload_keys if key in payload},
    }


def scrub_text_for_log(value: object, limit: int = 500) -> str:
    """清洗日志文本，避免常见密钥字段直接出现在日志中。"""

    text = str(value)
    for key in ["private_key", "preshared_key", "password", "token", "agent_token"]:
        text = re.sub(rf"({key}[\"']?\s*[=:]\s*[\"']?)[^,\s\"']+", r"\1***", text, flags=re.IGNORECASE)
    return text[:limit]


def summarize_task_result(result: dict[str, Any]) -> dict[str, Any]:
    """生成任务结果日志摘要，避免输出完整配置内容。"""

    summary: dict[str, Any] = {"keys": sorted(result.keys())}
    if "error" in result:
        summary["error"] = scrub_text_for_log(result.get("error"))
    if "runtime_status" in result:
        summary["runtime_status"] = result.get("runtime_status")
    if "changed" in result:
        summary["changed"] = result.get("changed")
    if "applied" in result:
        summary["applied"] = result.get("applied")
    if "valid" in result:
        summary["valid"] = result.get("valid")
    return summary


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


def method_accepts_args(method: Any, *args: Any) -> bool:
    """判断方法签名是否能接收指定参数，避免用 TypeError 做兼容分支。"""

    try:
        inspect.signature(method).bind(*args)
    except (TypeError, ValueError):
        return False
    return True


def send_heartbeat(client: AgentClient, snapshot: AgentSnapshot) -> None:
    """发送一次心跳，并兼容测试替身的旧签名。"""

    heartbeat = client.heartbeat
    if method_accepts_args(heartbeat, snapshot.capabilities, snapshot.platform):
        heartbeat(snapshot.capabilities, snapshot.platform)
        return
    heartbeat()


def poll_tasks(client: AgentClient, snapshot: AgentSnapshot) -> list[dict[str, Any]]:
    """拉取待执行任务，并兼容测试替身的旧签名。"""

    poll = client.poll_tasks
    if method_accepts_args(poll, snapshot.capabilities, snapshot.platform):
        return poll(snapshot.capabilities, snapshot.platform)
    if method_accepts_args(poll, snapshot.capabilities):
        return poll(snapshot.capabilities)
    return poll()


def heartbeat_interval_seconds(config: AgentConfig) -> float:
    """返回长任务期间后台心跳间隔。"""

    return max(float(MIN_POLL_INTERVAL_SECONDS), float(config.poll_interval))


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
                logger.warning("长任务后台心跳失败 error=%s", exc)

    thread = threading.Thread(target=loop, name="link42-agent-heartbeat", daemon=True)
    thread.start()
    return stop_event, thread


def backoff_seconds(poll_interval: int, consecutive_failures: int) -> float:
    """计算连接失败后的指数退避时间，并限制最大等待。"""

    return min(MAX_RETRY_BACKOFF_SECONDS, max(float(MIN_POLL_INTERVAL_SECONDS), float(poll_interval)) * (2 ** min(consecutive_failures, 6)))


def sleep_with_jitter(base_seconds: float, jitter: float) -> float:
    """在轮询间隔上加入随机抖动，避免多个 Agent 同步冲击代理。"""

    ratio = max(0.0, min(1.0, float(jitter)))
    delay = max(1.0, base_seconds * (1.0 + random.uniform(-ratio, ratio)))
    time.sleep(delay)
    return delay


def link_monitor_worker_count(total: int) -> int:
    """计算链路监测并发数，默认最多 8 个探测同时执行。"""

    if total <= 0:
        return 0
    try:
        configured = int(os.getenv("LINK42_LINK_MONITOR_WORKERS", "8"))
    except ValueError:
        configured = 8
    return max(1, min(total, configured if configured > 0 else 1))


def probe_single_link_monitor(monitor: dict[str, Any]) -> dict[str, Any]:
    """探测单个链路监测目标并带上 monitor_id。"""

    probe = probe_latency(monitor["target_host"], float(monitor.get("timeout_seconds") or 2))
    return {"monitor_id": monitor["id"], **probe}


def failed_link_monitor_result(monitor: dict[str, Any], exc: BaseException) -> dict[str, Any]:
    """把链路探测异常转换成可上报的失败样本。"""

    return {
        "monitor_id": monitor["id"],
        "checked_at": datetime.utcnow().isoformat(),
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


def run_once(
    client: AgentClient,
    config: Union[AgentConfig, str],
    snapshot: AgentSnapshot | None = None,
    log_state: AgentLogState | None = None,
) -> None:
    """轮询时刷新在线状态，长任务期间由后台线程补发心跳。"""

    if isinstance(config, str):
        config = AgentConfig(server_url="", node_id=0, token="", wireguard_dir=config)
    # 主循环负责 TTL 缓存；直接调用 run_once（例如单轮任务和测试）应
    # 重新采集，避免复用进程内其他调用留下的平台快照。
    snapshot = snapshot or collect_agent_snapshot()
    heartbeat_stop, heartbeat_thread = start_background_heartbeat(
        client,
        snapshot,
        heartbeat_interval_seconds(config),
    )
    try:
        if hasattr(client, "retry_task_reports"):
            client.retry_task_reports()
        # 主控在任务轮询时刷新心跳。结果积压时暂停领取，单独维持在线状态。
        if getattr(client, "pending_task_reports", None):
            send_heartbeat(client, snapshot)
            tasks = []
        else:
            tasks = poll_tasks(client, snapshot)
        if tasks:
            logger.info("拉取到 %d 个待执行任务 tasks=%s", len(tasks), [summarize_task(task) for task in tasks])
        else:
            log_idle_cycle(log_state)
        for task in tasks:
            task_id = task["id"]
            task_type = task["type"]
            started_at = time.monotonic()
            logger.info("开始执行任务 task_id=%s task_type=%s summary=%s", task_id, task_type, summarize_task(task))
            try:
                result = execute_task(task, config)
                status = "succeeded"
                if task_type == "agent.self_upgrade":
                    reset_snapshot_cache()
                logger.info(
                    "任务执行成功 task_id=%s task_type=%s duration=%.2fs result=%s",
                    task_id,
                    task_type,
                    time.monotonic() - started_at,
                    summarize_task_result(result),
                )
            except Exception as exc:  # noqa: BLE001
                # Agent 不能因为单个任务失败而退出；失败信息上报后继续处理后续任务。
                logger.exception(
                    "任务执行失败 task_id=%s task_type=%s duration=%.2fs error=%s",
                    task_id,
                    task_type,
                    time.monotonic() - started_at,
                    scrub_text_for_log(exc),
                )
                status = "failed"
                result = {
                    "error": truncate_task_error(exc),
                    "traceback": truncate_task_error(traceback.format_exc()),
                }
            try:
                # 网络上报失败与本机执行失败是不同事件，不能把已执行成功的
                # 网络操作改报为失败，也不能因此丢弃同一批已领取的后续任务。
                client.report_task(task_id, status, result)
                logger.debug("任务结果已上报 task_id=%s task_type=%s status=%s", task_id, task_type, status)
            except Exception as report_error:  # noqa: BLE001
                logger.warning("任务结果上报失败 task_id=%s status=%s error=%s", task_id, status, scrub_text_for_log(report_error))
        if hasattr(client, "poll_link_monitors") and hasattr(client, "report_link_monitor_results"):
            monitors = client.poll_link_monitors(snapshot.capabilities, snapshot.platform)
            if monitors:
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
    finally:
        heartbeat_stop.set()
        heartbeat_thread.join(timeout=1)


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
    log_state = AgentLogState()
    # Keep one client for the lifetime of the process.  AgentClient retains
    # task results that the controller has not acknowledged yet; recreating it
    # on every retry would silently lose those reports after a transient
    # connection failure and could cause the same local task to be executed
    # again once it expires on the controller.
    client: AgentClient | None = None
    registered: tuple[str, tuple[str, ...]] | None = None
    consecutive_failures = 0
    while True:
        try:
            if client is None:
                client = AgentClient(config)
            snapshot = cached_agent_snapshot()
            # 两种轮询都携带完整平台信息，只有注册额外上报主机名。
            hostname = get_hostname()
            identity = (hostname, tuple(snapshot.capabilities))
            if registered != identity or consecutive_failures:
                client.register(hostname, snapshot.capabilities, snapshot.platform)
                registered = identity
            log_snapshot_if_changed(snapshot, log_state)
            run_once(client, config, snapshot, log_state)
            consecutive_failures = 0
        except AgentConnectionError as exc:
            consecutive_failures += 1
            logger.error(
                "%s；请检查 LINK42_SERVER_URL、DNS 和网络连接，Agent 将在 %s 秒后重试",
                exc,
                backoff_seconds(config.poll_interval, consecutive_failures),
            )
        except AgentHttpError as exc:
            consecutive_failures += 1
            if exc.status_code == 401:
                logger.error(
                    "agent authentication failed: invalid node id or token; "
                    "rotate/copy a fresh deployment command from the controller"
                )
            elif exc.status_code == 403:
                logger.error(
                    "主控或前置 CDN/WAF 拒绝了 Agent 请求（HTTP 403）；"
                    "请检查是否对 /api/agent/* 启用了浏览器质询或访问限制 path=%s response=%s",
                    exc.path,
                    exc.body[:200],
                )
            else:
                logger.warning("Agent API 请求失败 status=%s path=%s body=%s", exc.status_code, exc.path, exc.body[:500])
        except Exception:  # noqa: BLE001
            consecutive_failures += 1
            # 中心 API 重启或网络短暂中断时，Agent 保持运行并在下一轮重试。
            logger.exception("Agent 主循环异常，等待下一轮重试")
        sleep_with_jitter(
            backoff_seconds(config.poll_interval, consecutive_failures),
            config.poll_jitter,
        )


if __name__ == "__main__":
    main()
