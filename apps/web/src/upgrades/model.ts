export const upgrades = "/api/agent-upgrades";
export const groupNames = { ready: "主控升级", manual: "安装器迁移", other: "暂不升级" };
export type Group = keyof typeof groupNames;
export type Mode = "ready" | "manual" | "current" | "offline" | "busy" | "unavailable";
export type Candidate = {
  node_id: number;
  revision: string;
  name: string;
  region: string | null;
  current_version: string | null;
  service: string;
  mode: Mode;
  reason: string;
  online: boolean;
};
export type Overview = {
  target_version: string;
  nodes: Candidate[];
  recent: Summary[];
  issue: string;
  max_parallel: number;
  max_nodes: number;
};
export const statusNames = {
  running: "升级中", paused: "已暂停", stopping: "停止中", stopped: "已停止", completed: "已完成", failed: "有失败",
};
export type Summary = {
  id: number;
  status: keyof typeof statusNames;
  target_version: string;
  created_at: string;
  batch_size: number;
  count: number;
};
export const memberNames = {
  waiting: "待下发", queued: "待领取", running: "执行中", confirming: "重启确认中",
  succeeded: "升级成功", failed: "升级失败", cancelled: "已取消",
};
export type Member = Pick<Candidate, "name" | "node_id" | "current_version" | "reason"> & {
  task_id: number | null;
  status: keyof typeof memberNames;
};
export type Batch = Summary & { revision: string; pause_reason: string; members: Member[] };
export type Control = "pause" | "resume" | "stop";
export type Migration = { filename: string; content: string; inventory: string };
export type Write = (action: () => Promise<void>) => void;
export type Plan = { selected: Candidate[]; batchSize: number; requestId: string };

export function active(batch: Summary) {
  return ["running", "paused", "stopping"].includes(batch.status);
}

export function groupsFor(nodes: Candidate[]): Record<Group, Candidate[]> {
  const groups: Record<Group, Candidate[]> = { ready: [], manual: [], other: [] };
  for (const node of nodes) {
    groups[node.mode === "manual" || node.mode === "ready" ? node.mode : "other"].push(node);
  }
  return groups;
}

export function filter(nodes: Candidate[], term: string) {
  const query = term.trim().toLocaleLowerCase();
  return nodes.filter((node) => [node.name, node.region, node.current_version, node.service, "#" + node.node_id]
    .some((item) => item?.toLocaleLowerCase().includes(query)));
}

/** 全选仅作用于当前筛选结果，保留隐藏项，最终确认按预检顺序呈现。 */
export function toggleNodes(previous: Set<number>, rows: Candidate[], checked: boolean, limit: number) {
  const next = new Set(previous);
  for (const row of rows) {
    if (!checked) next.delete(row.node_id);
    else if (next.size < limit) next.add(row.node_id);
  }
  return next;
}

export function planPayload(plan: Plan, version: string) {
  const base = {
    target_version: version,
    nodes: plan.selected.map(({ node_id, revision }) => ({ node_id, revision })),
  };
  if (plan.selected[0].mode === "manual") return base;
  return { ...base, batch_size: Math.min(plan.batchSize, plan.selected.length), request_id: plan.requestId };
}

export function requestId() {
  // 兼容内网 HTTP 面板。重试同一次确认时复用此 ID。
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, "0")).join("");
}

export function progress(batch: Batch) {
  const counts = { succeeded: 0, failed: 0, cancelled: 0, waiting: 0, working: 0 };
  for (const { status } of batch.members) {
    if (status === "succeeded" || status === "failed" || status === "cancelled" || status === "waiting") {
      counts[status]++;
    } else counts.working++;
  }
  return { ...counts, done: counts.succeeded + counts.failed + counts.cancelled };
}
