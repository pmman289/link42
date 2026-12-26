import { afterEach, describe, expect, it, vi } from "vitest";
import { Resource } from "./resource";

function pendingReads() {
  const requests: { signal: AbortSignal; respond: (response: Response) => void }[] = [];
  vi.stubGlobal("fetch", vi.fn((_path: string, { signal }: { signal: AbortSignal }) =>
    new Promise<Response>((respond) => { requests.push({ signal, respond }); })));
  return requests;
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("工作区资源", () => {
  it("同一编号的导入接口被替换后不能将新 Peer 与旧选择组合", async () => {
    const requests = pendingReads();
    const resource = new Resource("/api/wireguard/configs/1/peer", undefined, "selected");
    const read = resource.refresh();
    requests[0].respond(Response.json({ name: "other" }, { headers: { "X-Link42-Revision": "replaced" } }));
    await read;
    expect(resource.snapshot().data).toBeUndefined();
    expect(resource.snapshot().error).toContain("重新选择");
  });

  it("共享同一读取，手动刷新可抢先完成，晚到的未授权响应不会影响会话", async () => {
    const requests = pendingReads();
    const dispatchEvent = vi.fn();
    vi.stubGlobal("window", { dispatchEvent });
    const items = new Resource<string[]>("/api/nodes");
    const original = items.refresh();
    expect(items.refresh()).toBe(original);
    expect(requests).toHaveLength(1);
    const latest = items.refresh(true);
    expect(requests[0].signal.aborted).toBe(true);
    requests[1].respond(Response.json(["new"]));
    await latest;
    requests[0].respond(new Response("", { status: 401 }));
    await original;
    expect(dispatchEvent).not.toHaveBeenCalled();
    expect(items.snapshot()).toMatchObject({ data: ["new"], error: "", loading: false });
  });

  it("切换资源后终止读取，不覆盖新面板，也不会泄漏过期错误", async () => {
    const requests = pendingReads();
    const resource = new Resource<string[]>("/api/nodes/8/connections");
    const listener = vi.fn();
    const unsubscribe = resource.subscribe(listener);
    const first = resource.refresh();
    unsubscribe();
    resource.cancel();
    const second = resource.refresh();
    requests[0].respond(new Response("old", { status: 404 }));
    await first;
    expect(resource.refresh()).toBe(second);
    requests[1].respond(Response.json(["live"]));
    await second;
    expect(listener).toHaveBeenCalledOnce();
    expect(resource.snapshot().data).toEqual(["live"]);
  });

  it("局部更新保留上次完整读取时间和错误，完整写回才清除错误", async () => {
    const requests = pendingReads();
    const list = new Resource<number[]>("/api/items");
    list.accept([1, 2]);
    const timestamp = list.snapshot().updatedAt;
    const stale = list.refresh();
    requests[0].respond(new Response("gateway unavailable", { status: 503 }));
    await stale;
    const inFlight = list.refresh();
    list.patch((items) => [...items, 3]);
    requests[1].respond(Response.json([99]));
    await inFlight;
    expect(list.snapshot().updatedAt).toBe(timestamp);
    expect(list.snapshot().error).toMatch(/503/);
    expect(list.snapshot().data).toEqual([1, 2, 3]);
    list.accept([]);
    expect(list.snapshot()).toMatchObject({ data: [], error: "", loading: false });
  });

  it("尚未加载完整列表时局部写回不能伪造空列表", async () => {
    const requests = pendingReads();
    const list = new Resource<number[]>("/api/items");
    const refresh = list.refresh();
    list.patch(() => [3]);
    expect(list.snapshot().data).toBeUndefined();
    expect(requests[0].signal.aborted).toBe(false);
    requests[0].respond(Response.json([1, 2]));
    await refresh;
    expect(list.snapshot().data).toEqual([1, 2]);
  });

  it("路径为空时不发起请求，保留未激活状态", async () => {
    const requests = pendingReads();
    const inactive = new Resource(null);
    await inactive.refresh(true);
    expect(requests).toEqual([]);
    expect(inactive.snapshot()).toEqual({ error: "", loading: false });
  });
});
