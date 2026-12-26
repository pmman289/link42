"""按请求关联结构化日志和有界的进程内指标。"""
from __future__ import annotations

from contextvars import ContextVar
from datetime import datetime, timezone
import json
import logging
from pathlib import Path
import secrets
import sys
import threading
import time
import traceback

from starlette._utils import get_route_path
from fastapi import FastAPI
from pydantic import BaseModel
from sqlalchemy.exc import IntegrityError, OperationalError, SQLAlchemyError, TimeoutError as PoolTimeout
from starlette.datastructures import MutableHeaders
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from link42_common.diagnostics import scrub_text_for_log

from .web_access import add_security_headers


logger = logging.getLogger("link42.api.http")
request_id: ContextVar[str | None] = ContextVar("request_id", default=None)


class JsonLogFormatter(logging.Formatter):
    """只序列化允许的字段，异常堆栈不包含局部变量、SQL 参数或请求正文。"""

    def format(self, record: logging.LogRecord) -> str:
        event: dict[str, object] = {
            "time": datetime.fromtimestamp(record.created, timezone.utc).isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "logger": record.name,
            "message": scrub_text_for_log(record.getMessage(), limit=2048),
        }
        if correlation := request_id.get():
            event["request_id"] = correlation
        for key in ("method", "route", "http_status", "duration_ms"):
            if hasattr(record, key):
                event[key] = getattr(record, key)
        if record.exc_info and record.exc_info[0]:
            event["exception"] = record.exc_info[0].__name__
            event["frames"] = [
                f"{Path(frame.filename).name}:{frame.lineno} {frame.name}"
                for frame in traceback.extract_tb(record.exc_info[2], limit=-10)
            ]
        return json.dumps(event, ensure_ascii=False, separators=(",", ":"))


class ControllerHandler(logging.StreamHandler):
    """仅用于识别主控自己的输出，不接管宿主应用的日志配置。"""


def configure_logging(level_name: str) -> None:
    """重复创建应用时复用输出，测试捕获流切换后更新目标。"""

    root = logging.getLogger("link42")
    handler = next((item for item in root.handlers if isinstance(item, ControllerHandler)), None)
    if handler is None:
        handler = ControllerHandler(sys.stdout)
        root.addHandler(handler)
    else:
        handler.setStream(sys.stdout)
    handler.setFormatter(JsonLogFormatter())
    root.setLevel(level_name)
    root.propagate = False


class HttpMetrics(BaseModel):
    """计数以当前主控进程为范围，响应时间包括响应体发送。"""

    uptime_seconds: int
    in_flight: int
    completed: int
    response_classes: dict[str, int]
    mean_duration_ms: float
    slow_requests: int


class RequestMetrics:
    """固定数量的计数器，避免用路径或节点名称作为无界标签。"""

    def __init__(self) -> None:
        self._started = time.monotonic()
        self._lock = threading.Lock()
        self._in_flight = 0
        self._classes = {f"{x}xx": 0 for x in range(1, 6)}
        self._elapsed = 0.0
        self._slow = 0

    def begin(self) -> None:
        with self._lock:
            self._in_flight += 1

    def finish(self, status: int, duration: float, slow: bool) -> None:
        with self._lock:
            self._in_flight -= 1
            category = status // 100 if 100 <= status < 600 else 5
            self._classes[f"{category}xx"] += 1
            self._elapsed += duration
            self._slow += int(slow)

    def snapshot(self) -> HttpMetrics:
        with self._lock:
            count = sum(self._classes.values())
            return HttpMetrics(
                uptime_seconds=int(time.monotonic() - self._started),
                in_flight=self._in_flight,
                completed=count,
                response_classes=self._classes.copy(),
                mean_duration_ms=round(1000 * self._elapsed / max(1, count), 2),
                slow_requests=self._slow,
            )


metrics = RequestMetrics()


def _failure_response(scope: Scope, exc: Exception) -> Response:
    """对外统一返回错误类别。写入是否成功不确定时，客户端不得自动重放。"""

    headers = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}
    if isinstance(exc, IntegrityError):
        status, code, detail = 409, "conflict", "resource conflict"
    elif isinstance(exc, (OperationalError, PoolTimeout)):
        status, code, detail = 503, "unavailable", "database unavailable"
        headers["Retry-After"] = "2"
    elif isinstance(exc, SQLAlchemyError):
        status, code, detail = 500, "internal_error", "database request failed"
    else:
        status, code, detail = 500, "internal_error", "request failed"
    body = (
        {"error": {"code": code, "message": detail}}
        if get_route_path(scope).startswith("/third-party-api/")
        else {"detail": detail}
    )
    return add_security_headers(Request(scope), JSONResponse(body, status_code=status, headers=headers))


class RequestTelemetry:
    """纯 ASGI 中间件，避免缓冲下载或干扰连接断开事件。"""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        correlation = secrets.token_hex(12)
        context = request_id.set(correlation)
        started_at = time.monotonic()
        metrics.begin()
        status = 500
        sent = False

        async def send_with_id(message: Message) -> None:
            nonlocal status, sent
            if message["type"] == "http.response.start":
                sent = True
                status = message["status"]
                MutableHeaders(scope=message)["X-Request-ID"] = correlation
            await send(message)

        try:
            await self.app(scope, receive, send_with_id)
        except Exception as exc:
            # 默认服务器异常页和 traceback 可能包含原始请求内容或 SQL 参数。
            # 取消信号继续向上传播，发送过响应头后不能再返回第二个 JSON 响应。
            logger.exception("数据库请求失败" if isinstance(exc, SQLAlchemyError) else "未处理的请求异常")
            if sent:
                raise RuntimeError("HTTP response interrupted") from None
            await _failure_response(scope, exc)(scope, receive, send_with_id)
        finally:
            duration = time.monotonic() - started_at
            slow = duration >= 1
            metrics.finish(status, duration, slow)
            try:
                level = logging.ERROR if status >= 500 else logging.WARNING if status >= 400 or slow else logging.DEBUG
                if logger.isEnabledFor(level):
                    logger.log(level, "HTTP 请求", extra={
                        "method": scope["method"][:16],
                        "route": getattr(scope.get("route"), "path", None),
                        "http_status": status,
                        "duration_ms": round(duration * 1000, 2),
                    })
            finally:
                request_id.reset(context)


def install(app: FastAPI) -> None:
    """安装最外层 HTTP 观测和错误边界。"""

    app.add_middleware(RequestTelemetry)
