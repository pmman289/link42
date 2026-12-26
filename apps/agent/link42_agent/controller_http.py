"""主控 HTTP 访问的共同策略。服务器地址已配置，主控 API 不需要重定向。"""

from __future__ import annotations

import ssl
from urllib import error, request


class RejectRedirects(request.HTTPRedirectHandler):
    """在第二个请求发出之前拒绝跳转，避免跨站传输或 HTTPS 降级。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def controller_opener(context: ssl.SSLContext | None = None) -> request.OpenerDirector:
    return request.build_opener(RejectRedirects(), request.HTTPSHandler(context=context))


def open_controller_asset(req: request.Request, *, timeout: float):
    """仅允许完整的下载响应，失败时关闭错误页并省略正文。"""

    try:
        response = controller_opener().open(req, timeout=timeout)
    except error.HTTPError as exc:
        exc.close()
        raise RuntimeError(f"controller asset request failed (HTTP {exc.code})") from exc
    if response.getcode() != 200:
        response.close()
        raise RuntimeError("controller did not return a complete asset response")
    return response
