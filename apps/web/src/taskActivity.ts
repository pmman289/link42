import { parseApiDate } from "./dateTime";

export type TaskActivity = {
  id: number;
  type: string;
  status: string;
  queue: string;
  node_name: string | null;
  node_id: number;
  change_plan_id: number | null;
  created_at: string | null;
  started_at: string | null;
  deadline_at: string | null;
  finished_at: string | null;
  overdue: boolean;
};

export type TaskPage = {
  items: TaskActivity[];
  next_before_id: number | null;
  as_of: string;
};

export type TaskFilters = { node_id: string; status: string; queue: string; task_id: string };
export const emptyFilters: TaskFilters = { node_id: "", status: "", queue: "", task_id: "" };

export const taskStates: Record<string, string> = {
  pending: "排队中", running: "执行中", succeeded: "已成功", failed: "已失败", cancelled: "已取消",
};

const groups: Record<string, string> = {
  wireguard: "WireGuard", gre: "GRE", "node_plugin.bird": "BIRD", "node_plugin.port_inventory": "端口台账",
  "middleware.udp2raw": "udp2raw", "middleware.mimic": "mimic", "looking_glass.bird": "Looking Glass",
  looking_glass: "Looking Glass", agent: "Agent", middleware: "中间层",
};

const actions: Record<string, string> = {
  import_scan: "扫描配置", apply_config: "部署配置", read_config: "读取配置",
  status: "获取状态", start_interface: "启动接口", stop_interface: "停止接口", delete_config: "删除配置",
  apply: "应用配置", apply_many: "批量应用配置", start: "启动", stop: "停止", delete: "移除", install: "安装",
  scan: "扫描占用", self_upgrade: "升级", read: "读取文件", validate: "检查配置", list: "获取文件列表",
  route_lookup: "查询路由", routes_by_origin_as: "查询起源 AS", protocols: "查询协议",
  protocol_detail: "查询协议详情", ping: "连通性查询", traceroute: "路由跟踪",
};

export function taskTitle(type: string) {
  const split = type.lastIndexOf(".");
  const group = groups[type.slice(0, split)];
  const action = actions[type.slice(split + 1)];
  return typeof group === "string" && typeof action === "string" ? group + " · " + action : type;
}

/** 发送明确选中的条件，游标只用于向后读取，筛选值中不包含节点名称或凭据。 */
export function taskPath(filters: TaskFilters, cursor?: number) {
  const query = new URLSearchParams({ limit: "20" });
  for (const [key, value] of Object.entries(filters)) if (value) query.set(key, value);
  if (cursor != null) query.set("before_id", String(cursor));
  return "/api/tasks?" + query;
}

export function taskDuration(item: Pick<TaskActivity, "started_at" | "finished_at" | "status">, asOf: string) {
  const end = item.finished_at || (item.status === "running" ? asOf : null);
  if (!item.started_at || !end) return "—";
  const ms = parseApiDate(end).valueOf() - parseApiDate(item.started_at).valueOf();
  if (!Number.isFinite(ms) || ms < 0) return "—";
  if (ms < 1000) return ms + " ms";
  const seconds = Math.floor(ms / 1000);
  if (seconds < 60) return seconds + " 秒";
  if (seconds < 3600) return Math.floor(seconds / 60) + " 分 " + seconds % 60 + " 秒";
  return Math.floor(seconds / 3600) + " 时 " + Math.floor(seconds / 60) % 60 + " 分";
}
