import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { pollAgentTask } from "./pollAgentTask";
import { RequestGeneration, StaleRequestError } from "./requestGeneration";

beforeEach(() => { vi.useFakeTimers(); });
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

it.each(["succeeded", "failed", "cancelled"])("收到 %s 时停止请求", async (status) => {
  const fetch = vi.fn().mockResolvedValueOnce(Response.json({ status: "running" }))
    .mockResolvedValueOnce(Response.json({ status }));
  vi.stubGlobal("fetch", fetch);
  const result = pollAgentTask(5, new RequestGeneration().capture(), { immediate: true });
  await vi.advanceTimersByTimeAsync(1999);
  expect(fetch).toHaveBeenCalledTimes(1);
  await vi.advanceTimersByTimeAsync(1);
  expect((await result)?.status).toBe(status);
  expect(fetch.mock.calls.map(([path]) => path)).toEqual(["/api/tasks/5", "/api/tasks/5"]);
});

it("等待期间切换节点后停止轮询", async () => {
  const scope = new RequestGeneration();
  const fetch = vi.fn();
  vi.stubGlobal("fetch", fetch);
  const result = expect(pollAgentTask(8, scope.capture())).rejects.toBeInstanceOf(StaleRequestError);
  scope.invalidate();
  await vi.advanceTimersByTimeAsync(2000);
  await result;
  expect(fetch).not.toHaveBeenCalled();
});

it("请求期间关闭弹窗后忽略旧错误", async () => {
  const scope = new RequestGeneration();
  vi.stubGlobal("fetch", vi.fn(async () => {
    scope.invalidate();
    throw new Error("网络异常");
  }));
  await expect(pollAgentTask(8, scope.capture(), { immediate: true })).rejects.toBeInstanceOf(StaleRequestError);
});

it("到达次数上限立即返回，避免额外等待", async () => {
  const fetch = vi.fn().mockImplementation(async () => Response.json({ status: "pending" }));
  vi.stubGlobal("fetch", fetch);
  const result = pollAgentTask(5, new RequestGeneration().capture(), { attempts: 2, intervalMs: 500 });
  await vi.advanceTimersByTimeAsync(1000);
  expect(await result).toBeNull();
  expect(fetch).toHaveBeenCalledTimes(2);
});
