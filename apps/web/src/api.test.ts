import { afterEach, describe, expect, it, vi } from "vitest";
import { api, apiWithRevision, authRequests, AUTH_EXPIRED_EVENT, revisionHeaders } from "./api";
import { formatApiError, formatPluginTaskError } from "./errors";
import { StaleRequestError } from "./requestGeneration";
import { formatDateTime, parseApiDate } from "./dateTime";

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  authRequests.invalidate();
});

describe("API 请求", () => {
  it("从同次响应读取版本，空响应也更新后续写入条件", async () => {
    const fetch = vi.fn()
      .mockResolvedValueOnce(Response.json({ id: 1 }, { headers: { "X-Link42-Revision": "old" } }))
      .mockResolvedValueOnce(new Response(null, { status: 204, headers: { "X-Link42-Revision": "new" } }))
      .mockResolvedValueOnce(Response.json({ detail: "resource revision changed" }, { status: 412 }));
    vi.stubGlobal("fetch", fetch);
    const initial = await apiWithRevision("/api/items/1");
    expect(initial).toEqual({ data: { id: 1 }, revision: "old" });
    const saved = await apiWithRevision("/api/items/1", { method: "PATCH", headers: revisionHeaders(initial.revision) });
    expect(saved).toEqual({ data: undefined, revision: "new" });
    expect(new Headers(fetch.mock.calls[1][1].headers).get("X-Link42-If-Revision")).toBe("old");
    await expect(api("/api/items/1", { method: "DELETE", headers: revisionHeaders(saved.revision) }))
      .rejects.toThrow(/重新打开核对/);
    expect(fetch).toHaveBeenCalledTimes(3);
    expect(revisionHeaders(null)).toEqual({});
  });

  it("调用者主动终止与会话切换一样丢弃解析中的正文", async () => {
    const controller = new AbortController();
    const fetch = vi.fn().mockResolvedValue({
      ok: true, status: 200, json: async () => { controller.abort(); return { value: 1 }; },
    });
    vi.stubGlobal("fetch", fetch);
    await expect(api("/api/items", { signal: controller.signal })).rejects.toBeInstanceOf(StaleRequestError);
    await expect(api("/api/items", { signal: controller.signal })).rejects.toBeInstanceOf(StaleRequestError);
    expect(fetch).toHaveBeenCalledOnce();
  });

  it.each(["GET", "PATCH"])("%s 正文读取超时会取消并提示，不重复提交", async (method) => {
    vi.useFakeTimers();
    const fetch = vi.fn().mockImplementation(async (_path, options) => ({
      ok: true, status: 200,
      json: () => new Promise((_resolve, reject) => {
        options.signal.addEventListener("abort", () => reject(new Error("aborted")), { once: true });
      }),
    }));
    vi.stubGlobal("fetch", fetch);
    const response = api("/api/items", { method, timeoutMs: 100 });
    const check = expect(response).rejects.toThrow(method === "GET" ? /超时.*重试/ : /核对操作结果/);
    await vi.advanceTimersByTimeAsync(101);
    await check;
    expect(fetch).toHaveBeenCalledOnce();
    expect(vi.getTimerCount()).toBe(0);
  });

  it("JSON 异常不会把网关响应作为控制台提示，也不会残留定时器", async () => {
    vi.useFakeTimers();
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response("<html>proxy error</html>")));
    await expect(api("/api/items")).rejects.toThrow("主控返回的数据格式异常");
    expect(vi.getTimerCount()).toBe(0);
  });

  it("沿用自定义请求头，携带凭据并支持无响应体的删除", async () => {
    const fetch = vi.fn().mockResolvedValue(new Response(null, { status: 204 }));
    vi.stubGlobal("fetch", fetch);
    const headers = new Headers({ "X-Trace": "trace" });
    expect(await api("/api/example", { method: "DELETE", headers })).toBeUndefined();
    const request = fetch.mock.calls[0][1] as RequestInit;
    expect(request.credentials).toBe("include");
    expect(new Headers(request.headers).get("X-Trace")).toBe("trace");
    expect(new Headers(request.headers).get("X-Link42-CSRF")).toBe("1");
    expect(headers.has("X-Link42-CSRF")).toBe(false);
  });

  it("只让当前会话的 401 触发过期事件", async () => {
    const dispatchEvent = vi.fn();
    vi.stubGlobal("window", { dispatchEvent });
    vi.stubGlobal("fetch", vi.fn().mockImplementation(async () => new Response("expired", { status: 401 })));
    const old = api("/api/old");
    authRequests.invalidate();
    await expect(old).rejects.toBeInstanceOf(StaleRequestError);
    await expect(api("/api/branding", { skipAuth: true })).rejects.toThrow(/401/);
    await expect(api("/api/auth/login")).rejects.toThrow(/401/);
    expect(dispatchEvent).not.toHaveBeenCalled();
    await expect(api("/api/private")).rejects.toThrow(/401/);
    expect(dispatchEvent.mock.calls[0][0].type).toBe(AUTH_EXPIRED_EVENT);
  });

  it("读取 JSON 期间会话切换时丢弃旧数据", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue({
      ok: true, status: 200, json: () => { authRequests.invalidate(); return Promise.resolve({ old: true }); },
    }));
    await expect(api("/api/session")).rejects.toBeInstanceOf(StaleRequestError);
  });

  it("保留有效的参数提示，隐藏网关页面和过长响应", () => {
    expect(formatApiError(502, "<html>upstream</html>", "Bad Gateway")).toBe("502: Bad Gateway");
    expect(formatApiError(400, JSON.stringify({ detail: "node not found" }), "")).toContain("节点不存在");
    expect(formatApiError(400, "x".repeat(5000), "").length).toBeLessThan(1000);
    expect(formatApiError(400, "constructor", "")).toBe("400: constructor");
  });

  it("回滚失败的提示保留需要手工恢复的文件名", () => {
    const text = formatPluginTaskError({
      id: 1, node_id: 1, type: "node_plugin.bird.apply_many", status: "failed",
      result: { error: "BIRD rollback incomplete: /etc/bird/local.conf (BIRD resource changed on node)" },
    });
    expect(text).toContain("未完全恢复");
    expect(text).toContain("/etc/bird/local.conf");
  });
});

describe("API 时间", () => {
  it("旧版主控时间按 UTC 解析，保留显式时区", () => {
    const expected = Date.UTC(2026, 5, 3, 10, 15);
    expect(parseApiDate("2026-06-03T10:15:00").getTime()).toBe(expected);
    expect(parseApiDate("2026-06-03T18:15:00+08:00").getTime()).toBe(expected);
    expect(parseApiDate("2026-06-03 10:15:00.123456").getTime()).toBe(expected + 123);
    expect(formatDateTime(null)).toBe("未记录");
    expect(formatDateTime("bad")).toBe("bad");
  });
});
