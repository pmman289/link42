import { formatApiError } from "./errors";
import { RequestGeneration, StaleRequestError } from "./requestGeneration";

// 主控默认同源托管页面，开发环境由 Vite 代理 /api。
const API_BASE = (import.meta.env.VITE_LINK42_API_BASE || "").replace(/\/+$/, "");
export const DEFAULT_CONTROLLER_URL = import.meta.env.VITE_LINK42_CONTROLLER_URL || API_BASE;
export const AUTH_EXPIRED_EVENT = "link42:auth-expired";
export const authRequests = new RequestGeneration();

export class ApiError extends Error {
  constructor(readonly status: number, message: string) {
    super(message);
    this.name = "ApiError";
  }
}

export type ApiOptions = RequestInit & { skipAuth?: boolean; timeoutMs?: number };

/** 读取响应体也计入超时。写入超时后由操作者核对主控状态，禁止自动重放。 */
export function api<T>(path: string, options: ApiOptions = {}): Promise<T> {
  return authRequests.run(async (assertCurrent) => {
    const { skipAuth, headers: suppliedHeaders, timeoutMs, signal, ...request } = options;
    const headers = new Headers(suppliedHeaders);
    if (request.body != null && !(request.body instanceof FormData) && !headers.has("Content-Type")) {
      headers.set("Content-Type", "application/json");
    }
    if (!skipAuth) headers.set("X-Link42-CSRF", "1");
    if (signal?.aborted) throw new StaleRequestError();
    const controller = new AbortController();
    const cancel = () => controller.abort();
    signal?.addEventListener("abort", cancel, { once: true });
    const read = !request.method || /^(GET|HEAD)$/i.test(request.method);
    const timer = setTimeout(cancel, timeoutMs ?? (read ? 20000 : 45000));
    try {
      const response = await fetch(`${API_BASE}${path}`, {
        ...request, headers, signal: controller.signal, credentials: "include",
      });
      assertCurrent();
      if (controller.signal.aborted) throw new StaleRequestError();
      if (!response.ok) {
        const body = await response.text();
        assertCurrent();
        if (controller.signal.aborted) throw new StaleRequestError();
        if (response.status === 401 && path !== "/api/auth/login" && !skipAuth) {
          window.dispatchEvent(new CustomEvent(AUTH_EXPIRED_EVENT));
        }
        throw new ApiError(response.status, formatApiError(response.status, body, response.statusText));
      }
      if (response.status === 204) return undefined as T;
      const data = await response.json() as T;
      if (controller.signal.aborted) throw new StaleRequestError();
      return data;
    } catch (error) {
      if (signal?.aborted) throw new StaleRequestError();
      if (controller.signal.aborted) {
        throw new Error(read ? "读取主控数据超时，请重试。" : "等待主控响应超时，请先刷新并核对操作结果。");
      }
      if (error instanceof SyntaxError) throw new Error("主控返回的数据格式异常，请检查主控或反向代理。");
      if (error instanceof TypeError) throw new Error(read ? "无法连接主控，请检查网络后重试。" : "主控连接中断，请先刷新并核对操作结果。");
      throw error;
    } finally {
      clearTimeout(timer);
      signal?.removeEventListener("abort", cancel);
    }
  });
}
