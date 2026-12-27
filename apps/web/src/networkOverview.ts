import { nodeEndpointOptions } from "./nodeForms";
import { regionKey, regionLabel, regionOptionName } from "./regions";
import { monitoringPaused, topologySingleEdgeTone } from "./topologyState";
import type { ConnectionEndpointItem, ConnectionItem, NodeItem, TopologyEdge, TopologyNode } from "./types";

export type NetworkView = "overview" | "links" | "nodes" | "tasks";
export type NodeFilter = "all" | "online" | "unavailable";
export type Direction = "local" | "peer";
export type LinkFilter = "all" | "attention" | "unmonitored";

export const statusNames: Record<string, string> = {
  online: "在线", offline: "离线", unknown: "未知",
};

export function isNodeSelectable(node: Pick<NodeItem, "status">): boolean {
  return node.status === "online";
}

export function platformName(node: Pick<NodeItem, "agent_platform">): string {
  const manager = node.agent_platform?.service_manager;
  if (manager === "openwrt-uci") return "OpenWrt";
  if (manager === "openrc") return "OpenRC";
  if (manager === "systemd" || manager === "direct-wg-quick") return "Linux";
  return "节点";
}

export function nodeLocation(node: NodeItem): string {
  return nodeEndpointOptions(node)[0] || node.hostname || "未配置入口";
}

function matches(query: string, fields: (string | null | undefined)[]): boolean {
  return !query || fields.some((field) => field?.toLowerCase().includes(query));
}

/** 查找所有入口地址，按地域合并结果。未在线包含尚未注册的节点。 */
export function filterNodes(nodes: NodeItem[], search: string, filter: NodeFilter) {
  const query = search.trim().toLowerCase();
  const groups = new Map<string, NodeItem[]>();
  let count = 0;
  let online = 0;
  for (const node of nodes) {
    const region = regionKey(node);
    if (query && !matches(query, [
      node.name, node.hostname, node.region, regionLabel(region), regionOptionName(node.region ?? ""),
      node.management_ip, node.public_ip, node.topology_endpoint,
      ...node.endpoint_ips, ...node.internal_ipv4s,
    ])) continue;
    count++;
    const active = isNodeSelectable(node);
    if (active) online++;
    if (filter !== "all" && active !== (filter === "online")) continue;
    const group = groups.get(region);
    if (group) group.push(node);
    else groups.set(region, [node]);
  }
  const sorted = Array.from(groups, ([key, items]) => ({ region: regionLabel(key), items }))
    .sort((a, b) => Number(a.region === "未设置地域") - Number(b.region === "未设置地域")
      || a.region.localeCompare(b.region, "zh-Hans-CN", { numeric: true }));
  return { groups: sorted, count, online };
}

export function nodeMap(nodes: TopologyNode[]) {
  return new Map(nodes.map((node) => [node.id, node]));
}

export function linkQuality(edge: TopologyEdge) {
  const tone = topologySingleEdgeTone(edge);
  const label = {
    healthy: "正常", warning: "波动", critical: "不可达", inactive: monitoringPaused(edge) ? "已暂停" : "已停用",
    unknown: edge.local_monitor || edge.peer_monitor ? "等待采样" : "未监测",
  }[tone];
  return { tone, label };
}

export function linkEndpoints(edge: TopologyEdge, nodes: Map<number, TopologyNode>) {
  const point = (side: Direction) => {
    const id = edge[`${side}_node_id`];
    const node = nodes.get(id);
    return {
      id, name: node?.name || `节点 #${id}`, interfaceName: edge[`${side}_interface_name`],
      monitor: edge[`${side}_monitor`], side,
    };
  };
  return [point("local"), point("peer")] as const;
}

export function needsAttention(edge: TopologyEdge) {
  const { tone } = linkQuality(edge);
  return tone === "critical" || tone === "warning";
}

export function filterLinks(
  edges: TopologyEdge[], nodes: Map<number, TopologyNode>, search: string, filter: LinkFilter, protocol: string,
) {
  const query = search.trim().toLowerCase();
  return edges.filter((edge) => {
    if (protocol !== "all" && edge.protocol_type !== protocol) return false;
    if (filter === "attention" && !needsAttention(edge)) return false;
    if (filter === "unmonitored" && edge.local_monitor && edge.peer_monitor) return false;
    return matches(query, [
      edge.protocol_label, edge.middleware_type,
      ...linkEndpoints(edge, nodes).flatMap((endpoint) => [endpoint.name, endpoint.interfaceName, endpoint.monitor?.target_host]),
    ]);
  });
}

/** 选择有响应的节点打开配置，避免直接从掉线的一端发起操作。 */
export function preferredEnd(edge: TopologyEdge, nodes: NodeItem[], current: number | null): Direction | null {
  const online = (id: number) => nodes.some((node) => node.id === id && isNodeSelectable(node));
  if (current === edge.peer_node_id && online(current)) return "peer";
  if (online(edge.local_node_id)) return "local";
  return online(edge.peer_node_id) ? "peer" : null;
}

export function displayNumber(value: number | null): string {
  if (value === null || !Number.isFinite(value)) return "—";
  if (value > 0 && value < 0.01) return "<0.01";
  return String(Number(value.toFixed(value < 1 ? 2 : 1)));
}


// 把运行状态转换成界面标签。
export function statusLabel(status: string): string {
  // 统一把运行状态转换成界面文案。
  const labels: Record<string, string> = {
    running: "已连接",
    stopped: "已断开",
    starting: "启动中",
    stopping: "断开中",
    failed: "操作失败",
    changing: "变更中",
    partial: "部分已连接",
    unknown: "未知",
  };
  return labels[status] || status;
}

// 读取连接中指定角色的端点。
export function connectionEndpointByRole(connection: ConnectionItem | null, role: "local" | "peer"): ConnectionEndpointItem | null {
  return connection?.endpoints.find((endpoint) => endpoint.role === role) || null;
}

// 读取连接中当前节点对应的端点。
export function connectionEndpointForNode(connection: ConnectionItem | null, nodeId: number | null): ConnectionEndpointItem | null {
  if (!connection || !nodeId) return null;
  return connection.endpoints.find((endpoint) => endpoint.node_id === nodeId) || null;
}

// 读取连接中当前节点的对端端点。
export function connectionPeerEndpointForNode(connection: ConnectionItem | null, nodeId: number | null): ConnectionEndpointItem | null {
  if (!connection || !nodeId) return null;
  return connection.endpoints.find((endpoint) => endpoint.node_id !== nodeId) || null;
}

// 读取 GRE 端点协议配置中的字符串字段。
export function greProtocolString(endpoint: ConnectionEndpointItem | null, key: string): string {
  const value = endpoint?.protocol_config?.[key];
  return typeof value === "string" ? value : "";
}
