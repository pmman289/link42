"""统一的 API 校验响应和 Looking Glass 错误结构。"""

from __future__ import annotations

from starlette._utils import get_route_path
from fastapi import Request, Response
from fastapi.exception_handlers import http_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException

LOOKING_GLASS_API_PREFIX = "/third-party-api/looking-glass/v1"


def looking_glass_path(path: str) -> bool:
    return path == LOOKING_GLASS_API_PREFIX or path.startswith(LOOKING_GLASS_API_PREFIX + "/")


async def http_error_handler(request: Request, exc: Exception) -> Response:
    """框架级错误也遵循第三方响应契约，其他 HTTP 接口保留 FastAPI 行为。"""

    if not isinstance(exc, HTTPException):
        raise exc
    if not looking_glass_path(get_route_path(request.scope)):
        return await http_exception_handler(request, exc)
    code, message = {
        400: ("invalid_request", "请求参数无效"),
        401: ("invalid_api_key", "API Token 无效或已过期"),
        403: ("permission_denied", "API Token 缺少访问权限"),
        404: ("not_found", "请求的资源不存在"),
        405: ("method_not_allowed", "不支持此请求方法"),
        413: ("request_too_large", "请求体过大"),
    }.get(exc.status_code, ("request_failed", "请求处理失败"))
    return JSONResponse(
        status_code=exc.status_code,
        headers=exc.headers,
        content={"error": {"code": code, "message": message}},
    )


class LookingGlassApiError(Exception):
    """第三方 Looking Glass API 使用的稳定错误对象。"""

    def __init__(self, status_code: int, code: str, message: str) -> None:
        """保存 HTTP 状态码、机器可读错误码和用户可读错误信息。"""

        self.status_code = status_code
        self.code = code
        self.message = message
        super().__init__(message)


async def looking_glass_api_error_handler(request: Request, exc: Exception) -> JSONResponse:
    """把 Looking Glass 专用异常渲染成第三方 API 文档约定的错误格式。"""

    if not isinstance(exc, LookingGlassApiError):
        raise exc
    return JSONResponse(status_code=exc.status_code, content={"error": {"code": exc.code, "message": exc.message}})


async def looking_glass_validation_error_handler(request: Request, exc: Exception) -> JSONResponse:
    """把第三方 Looking Glass 请求校验错误转换成稳定错误格式。"""

    if not isinstance(exc, RequestValidationError):
        raise exc
    if looking_glass_path(get_route_path(request.scope)):
        return JSONResponse(
            status_code=400,
            content={"error": {"code": "invalid_request", "message": "请求参数无效"}},
        )
    # 默认错误包含原始 input；它可能携带密钥、极深 JSON 或 NaN，
    # 既会泄露输入，也可能让错误响应本身序列化失败。前端只需要这三个字段。
    details = [{key: error[key] for key in ("loc", "msg", "type") if key in error} for error in exc.errors()]
    return JSONResponse(status_code=422, content={"detail": details})


def api_error(status_code: int, code: str, message: str) -> LookingGlassApiError:
    """生成第三方 API 使用的稳定错误结构。"""

    return LookingGlassApiError(status_code=status_code, code=code, message=message)
