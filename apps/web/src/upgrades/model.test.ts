import { describe, expect, it } from "vitest";
import { active, filter, groupsFor, planPayload, progress, toggleNodes, type Batch, type Candidate, type Mode } from "./model";

function node(node_id: number, mode: Mode = "ready"): Candidate {
  return {
    node_id, revision: "a".repeat(64), mode, name: "Node " + node_id, current_version: "0.7.0",
    region: node_id === 2 ? "香港" : null, service: "systemd", reason: "", online: mode !== "offline",
  };
}

describe("批量升级预检", () => {
  const nodes = [node(1), node(2), node(3), node(4)];

  it("不同升级方式不能混选，其他状态保留原因", () => {
    const groups = groupsFor([node(1), node(2, "manual"), node(3, "busy"), node(4, "offline"),
      node(5, "unavailable"), node(6, "current")]);
    expect(groups.ready).toEqual([node(1)]);
    expect(groups.manual).toEqual([node(2, "manual")]);
    expect(groups.other.map((row) => row.mode)).toEqual(["busy", "offline", "unavailable", "current"]);
  });

  it("筛选和全选只修改可见节点，达到上限时保留已有选择", () => {
    const chosen = new Set([3]);
    const next = toggleNodes(chosen, filter(nodes, "香港"), true, 2);
    expect(chosen).toEqual(new Set([3]));
    expect(next).toEqual(new Set([3, 2]));
    expect(toggleNodes(next, nodes, true, 2)).toEqual(next);
    expect(toggleNodes(next, filter(nodes, " #2 "), false, 2)).toEqual(chosen);
    expect(filter(nodes, "NODE 3")).toEqual([node(3)]);
    expect(filter(nodes, " SystemD ")).toEqual(nodes);
    expect(filter(nodes, "7.0")).toEqual(nodes);
  });

  it("只提交确认时的版本和节点快照，迁移文件不带执行参数", () => {
    const plan = { selected: [node(2)], batchSize: 3, requestId: "9".repeat(32) };
    const basic = { target_version: "0.7.1", nodes: [{ node_id: 2, revision: node(2).revision }] };
    expect(planPayload(plan, "0.7.1")).toEqual({ ...basic, batch_size: 1, request_id: plan.requestId });
    expect(planPayload({ ...plan, selected: [node(2, "manual")] }, "0.7.1")).toEqual(basic);
  });

  it("重启确认中仍算处理中，暂停和停止中的批次继续跟踪", () => {
    const batch: Batch = {
      id: 1, status: "paused", created_at: "", batch_size: 3, count: 7, revision: "", target_version: "0.7.1", pause_reason: "",
      members: (["queued", "running", "confirming", "waiting", "succeeded", "failed", "cancelled"] as const)
        .map((status, i) => ({ ...node(i + 1), status, task_id: null })),
    };
    expect(progress(batch)).toEqual({ done: 3, succeeded: 1, failed: 1, cancelled: 1, working: 3, waiting: 1 });
    expect(active(batch)).toBe(true);
    expect(active({ ...batch, status: "stopping" })).toBe(true);
    expect(active({ ...batch, status: "failed" })).toBe(false);
    expect(active({ ...batch, status: "stopped" })).toBe(false);
  });
});
