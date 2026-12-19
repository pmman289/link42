import { describe, expect, it } from "vitest";
import { connectionState } from "./connectionState";

describe("操作按钮根据全部端点判定", () => {
  it("未知或单边断开时仍可停止，不能当作已断开", () => {
    for (const statuses of [[], ["unknown"], ["stopped", "running"], ["failed", "stopped"], ["stopped", "unknown"]]) {
      expect(connectionState(statuses)).toEqual({ busy: false, stopped: false, running: false });
    }
  });

  it("任意一端变更中时等待，两端均完成才能标为已连接或已断开", () => {
    expect(connectionState(["stopped", "starting"]).busy).toBe(true);
    expect(connectionState(["stopping", "running"]).busy).toBe(true);
    expect(connectionState(["running", "running"]).running).toBe(true);
    expect(connectionState(["stopped", "stopped"]).stopped).toBe(true);
    expect(connectionState(["stopped"]).stopped).toBe(true);
  });
});
