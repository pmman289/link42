"""轮询调度与进程退出信号。所有等待都可以由停止事件唤醒。"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
import logging
import random
import signal
import threading
import time

from link42_common.diagnostics import scrub_text_for_log

from .config import AgentConfig, MIN_POLL_INTERVAL_SECONDS


logger = logging.getLogger("link42.agent")
MAX_RETRY_BACKOFF_SECONDS = 30.0
# 主控默认 60 秒离线。长任务和长轮询间隔都给一次短暂心跳失败留出余量。
MAX_HEARTBEAT_INTERVAL_SECONDS = 20.0


@contextmanager
def shutdown_event() -> Iterator[threading.Event]:
    """SIGTERM/SIGINT 只通知主循环，避免在原子写入或配置恢复过程中抛出异常。"""

    stop = threading.Event()
    previous = {}
    try:
        if threading.current_thread() is threading.main_thread():
            for signum in (signal.SIGTERM, signal.SIGINT):
                previous[signum] = signal.signal(signum, lambda *_: stop.set())
        yield stop
    finally:
        for signum, handler in previous.items():
            signal.signal(signum, handler)


def heartbeat_interval_seconds(config: AgentConfig) -> float:
    return min(MAX_HEARTBEAT_INTERVAL_SECONDS, max(float(MIN_POLL_INTERVAL_SECONDS), float(config.poll_interval)))


def backoff_seconds(poll_interval: int, consecutive_failures: int) -> float:
    """正常轮询尊重配置间隔，连接错误时单独限制退避时间。"""

    base = max(float(MIN_POLL_INTERVAL_SECONDS), float(poll_interval))
    if consecutive_failures <= 0:
        return base
    return min(MAX_RETRY_BACKOFF_SECONDS, base * (2 ** min(consecutive_failures, 6)))


def sleep_with_jitter(
    base_seconds: float,
    jitter: float,
    *,
    stop: threading.Event | None = None,
    heartbeat: Callable[[], None] | None = None,
) -> float:
    """默认轮询只等待一次。超长空闲间隔按心跳截止时间分段，不占用后台线程。"""

    ratio = max(0.0, min(1.0, float(jitter)))
    delay = max(1.0, base_seconds * (1.0 + random.uniform(-ratio, ratio)))
    if heartbeat is None:
        delay = min(delay, MAX_RETRY_BACKOFF_SECONDS)
    wait = stop.wait if stop is not None else time.sleep
    remaining = delay
    while heartbeat is not None and remaining > MAX_HEARTBEAT_INTERVAL_SECONDS:
        if wait(MAX_HEARTBEAT_INTERVAL_SECONDS):
            return delay - remaining
        remaining -= MAX_HEARTBEAT_INTERVAL_SECONDS
        started = time.monotonic()
        try:
            heartbeat()
        except Exception as exc:
            logger.warning("空闲期间心跳失败 error=%s", scrub_text_for_log(exc))
        remaining -= time.monotonic() - started
    if remaining > 0:
        wait(remaining)
    return delay
