import { isIpAddress } from "./formRules";
import type { ConnectionItem, LinkMonitor, LinkMonitorSummary, MonitorDialogTarget } from "./types";

type MonitorSettings = Pick<LinkMonitor, "id" | "name" | "target_host" | "interval_seconds" | "retention_days" | "enabled">;

export type MonitorSnapshot = {
  monitor: LinkMonitor | null;
  revision: string | null;
  instance: string;
  version: string;
};

/** 两次 GET 分别按端点和监测 ID 寻址。即使 ID 恰好相同，也必须核对协议、方向和目标。 */
export function monitorSnapshot(
  target: MonitorDialogTarget, monitor: LinkMonitor | null, revision: string | null,
  summary?: LinkMonitorSummary | null,
): MonitorSnapshot {
  const wrongTarget = new Error("监测数据与当前链路不匹配，请刷新后重新打开监测。");
  // 主控版本头依次包含节点、实例摘要和设置摘要。未知格式作为不可拆分的版本处理。
  const parts = revision?.match(/^(\d+)\.([0-9a-f]{64})\.([0-9a-f]{64}|empty)$/);
  if (parts && (Number(parts[1]) !== target.nodeId || (parts[3] === "empty") !== (monitor === null))) throw wrongTarget;
  if (monitor) {
    const endpoint = monitor.interface_id !== null
      ? `wireguard:${monitor.interface_id}` : `gre:${monitor.connection_endpoint_id}`;
    if (!Number.isSafeInteger(monitor.id) || monitor.id <= 0 || monitor.node_id !== target.nodeId || endpoint !== target.key ||
        (monitor.interface_id !== null && monitor.connection_endpoint_id !== null)) throw wrongTarget;
    for (const stats of [summary, monitor.summary]) {
      if (stats && (stats.monitor_id !== monitor.id || stats.target_host !== monitor.target_host)) throw wrongTarget;
    }
  }
  const instance = JSON.stringify([target.nodeId, target.key, monitor?.id, monitor?.target_host, parts?.[2] ?? revision]);
  // 不纳入 last_checked_at、next_due_at 和统计量，正常采样不会使正在编辑的表单过期。
  const version = JSON.stringify([
    instance, revision, monitor?.name, monitor?.interval_seconds, monitor?.retention_days, monitor?.enabled,
  ]);
  return { monitor, revision, instance, version };
}

/** 允许合并不同字段的修改。同一字段已被改为第三种值时，保留草稿并要求重新核对。 */
export function monitorConflict(initial: MonitorSettings, current: MonitorSettings, changes: Partial<MonitorSettings>) {
  return (Object.keys(changes) as (keyof MonitorSettings)[]).some((key) =>
    initial[key] !== current[key] && changes[key] !== current[key]);
}

/** 新建时绑定当前方向，编辑时只提交相对首次打开设置的修改，避免覆盖其他人刚改的保留期。 */
export function monitorRequest(apiPath: string, values: FormData, initial?: MonitorSettings) {
  const name = String(values.get("name") ?? "").trim();
  const settings = {
    ...(name ? { name } : {}),
    target_host: String(values.get("target_host") ?? "").trim(),
    interval_seconds: Number(values.get("interval_seconds")),
    retention_days: Number(values.get("retention_days")),
    enabled: values.has("enabled"),
  };
  if (!initial) return { path: apiPath, method: "POST", settings };
  const changes = Object.fromEntries(Object.entries(settings).filter(([key, value]) =>
    initial[key as keyof MonitorSettings] !== value));
  return { path: `/api/link-monitors/${initial.id}`, method: "PATCH", settings: changes };
}

/** 拓扑中的端点 ID 对应 WireGuard 接口或 GRE 端点，两种协议的 ID 可能重合。 */
export function monitorTarget(
  protocol: string, id: number, nodeId: number, nodeName: string, subject: string, connection?: ConnectionItem,
): MonitorDialogTarget {
  const key = `${protocol}:${id}`;
  const resource = protocol === "wireguard" ? "wireguard/configs" : "connection-endpoints";
  return {
    key, apiPath: `/api/${resource}/${id}/link-monitor`, nodeId, nodeName, subject,
    suggestedIp: connection && suggestedIp(connection, key),
  };
}

/** 优先探测对端隧道 IP。手动 GRE 可从配置中读取对端地址，其次才考虑主机路由。 */
export function suggestedIp(connection: ConnectionItem, key: string): string {
  const local = connection.endpoints.find((ep) => ep.endpoint_ref === key);
  if (!local) return "";
  const peer = connection.endpoints.find((ep) => ep !== local);
  const addresses = local.protocol_config.peer_tunnel_ips;
  const hostRoutes = local.routes.filter((route) => {
    const [ip, mask] = route.trim().split("/");
    return !mask || mask === (ip.includes(":") ? "128" : "32");
  });
  const candidates = [...(peer?.tunnel_ips ?? []), ...(Array.isArray(addresses) ? addresses.map(String) : []), ...hostRoutes];
  return candidates.map((candidate) => candidate.trim().split("/")[0]).find(isIpAddress) || "";
}
