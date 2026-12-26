import { describe, expect, it } from "vitest";
import { emptyFilters, taskDuration, taskPath, taskTitle } from "./taskActivity";

describe("任务记录", () => {
  it("按所选条件和独立游标查询", () => {
    expect(taskPath(emptyFilters)).toBe("/api/tasks?limit=20");
    expect(taskPath({ ...emptyFilters, node_id: "6", status: "failed" }, 21))
      .toBe("/api/tasks?limit=20&node_id=6&status=failed&before_id=21");
  });

  it("使用服务端快照时间，结束任务缺时间不估算", () => {
    const task = { started_at: "2026-09-01 08:14:00", finished_at: null, status: "running" };
    expect(taskDuration(task, "2026-09-01T16:15:02+08:00")).toBe("1 分 2 秒");
    expect(taskDuration({ ...task, status: "failed" }, "2026-09-01 08:15:00")).toBe("—");
    expect(taskDuration({ ...task, finished_at: "2026-09-01 08:14:00.504" }, "")).toBe("504 ms");
    expect(taskDuration({ ...task, finished_at: "2026-09-01 07:00:00" }, "")).toBe("—");
    expect(taskDuration({ ...task, started_at: null }, "2026-09-01 08:14:01")).toBe("—");
  });

  it("保留未知任务名以兼容新节点", () => {
    expect(taskTitle("wireguard.apply_config")).toBe("WireGuard · 部署配置");
    expect(taskTitle("node_plugin.bird.validate")).toBe("BIRD · 检查配置");
    expect(taskTitle("agent.future")).toBe("agent.future");
    expect(taskTitle("constructor.toString")).toBe("constructor.toString");
  });
});
