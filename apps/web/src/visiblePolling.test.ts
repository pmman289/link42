import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { pollWhileVisible } from "./visiblePolling";

let page: EventTarget & { hidden: boolean };

beforeEach(() => {
  vi.useFakeTimers();
  page = Object.assign(new EventTarget(), { hidden: false });
  vi.stubGlobal("document", page);
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

function setHidden(hidden: boolean) {
  page.hidden = hidden;
  page.dispatchEvent(new Event("visibilitychange"));
}

it("首页初次读取后等一个周期，后台停止，恢复只立即刷新一次", () => {
  const refresh = vi.fn();
  const stop = pollWhileVisible(refresh, 5000);
  vi.advanceTimersByTime(4999);
  expect(refresh).not.toHaveBeenCalled();
  vi.advanceTimersByTime(1);
  expect(refresh).toHaveBeenCalledTimes(1);
  setHidden(true);
  vi.advanceTimersByTime(60000);
  expect(refresh).toHaveBeenCalledTimes(1);
  setHidden(false);
  setHidden(false);
  expect(refresh).toHaveBeenCalledTimes(2);
  vi.advanceTimersByTime(5000);
  expect(refresh).toHaveBeenCalledTimes(3);
  stop();
  setHidden(true);
  setHidden(false);
  vi.advanceTimersByTime(5000);
  expect(refresh).toHaveBeenCalledTimes(3);
  expect(vi.getTimerCount()).toBe(0);
});

it("后台打开的连接不下发状态任务，切回可见后关闭会移除监听", () => {
  page.hidden = true;
  const refresh = vi.fn();
  const stop = pollWhileVisible(refresh, 3000, true);
  vi.advanceTimersByTime(30000);
  expect(refresh).not.toHaveBeenCalled();
  setHidden(false);
  expect(refresh).toHaveBeenCalledTimes(1);
  setHidden(true);
  stop();
  setHidden(false);
  expect(refresh).toHaveBeenCalledTimes(1);
  expect(vi.getTimerCount()).toBe(0);
});

it("前台打开配置时仍立即请求运行状态", () => {
  const refresh = vi.fn();
  const stop = pollWhileVisible(refresh, 3000, true);
  expect(refresh).toHaveBeenCalledTimes(1);
  vi.advanceTimersByTime(3000);
  expect(refresh).toHaveBeenCalledTimes(2);
  stop();
});
