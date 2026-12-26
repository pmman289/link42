import { isIpAddress } from "./formRules";
import type { ConnectionItem, LinkMonitor, MonitorDialogTarget } from "./types";

type MonitorSettings = Pick<LinkMonitor, "id" | "name" | "target_host" | "interval_seconds" | "retention_days" | "enabled">;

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
