import { formatApiError } from "./errors";
import { RequestGeneration } from "./requestGeneration";

// 主控默认同源托管页面，开发环境由 Vite 代理 /api。
const API_BASE = (import.meta.env.VITE_LINK42_API_BASE || "").replace(/\/+$/, "");
export const DEFAULT_CONTROLLER_URL = import.meta.env.VITE_LINK42_CONTROLLER_URL || API_BASE;
export const AUTH_EXPIRED_EVENT = "link42:auth-expired";
export const authRequests = new RequestGeneration();

type ApiOptions = RequestInit & { skipAuth?: boolean };

/** 切换会话时同时作废正在解析的响应，旧请求的 401 不能注销新会话。 */
export function api<T>(path: string, options: ApiOptions = {}): Promise<T> {
  return authRequests.run(async (assertCurrent) => {
    const { skipAuth, headers: suppliedHeaders, ...request } = options;
    const headers = new Headers(suppliedHeaders);
    if (request.body != null && !(request.body instanceof FormData) && !headers.has("Content-Type")) {
      headers.set("Content-Type", "application/json");
    }
    if (!skipAuth) headers.set("X-Link42-CSRF", "1");
    const response = await fetch(`${API_BASE}${path}`, {
      ...request,
      headers,
      credentials: "include",
    });
    assertCurrent();
    if (!response.ok) {
      const body = await response.text();
      assertCurrent();
      if (response.status === 401 && path !== "/api/auth/login" && !skipAuth) {
        window.dispatchEvent(new CustomEvent(AUTH_EXPIRED_EVENT));
      }
      throw new Error(formatApiError(response.status, body, response.statusText));
    }
    if (response.status === 204) return undefined as T;
    return response.json() as Promise<T>;
  });
}
