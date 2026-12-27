import { linkQuality, nodeMap } from "../networkOverview";
import {
  formatLatency, formatLoss, groupTopologyEdges, summarizeMonitors, topologyEdgeReading,
  type TopologyTone,
} from "../topologyState";
import type { TopologyDisplayEdge, TopologyEdge, TopologyNode, TopologyResponse } from "../types";

/** 保留真实接口及方向。异常列表按隧道计数，邻居和矩阵按无向节点对计数。 */
export type Tunnel = {
  link: TopologyEdge;
  pairId: string;
  tone: TopologyTone;
  label: string;
  latency: number | null;
  loss: number | null;
  caption: string;
};

export type Relationship = TopologyDisplayEdge & {
  tone: TopologyTone;
  latency: number | null;
  caption: string;
  description: string;
  tunnels: Tunnel[];
  failed: number;
  warnings: number;
};

export const toneText: Record<TopologyTone, string> = {
  critical: "不可达", warning: "波动", healthy: "正常", unknown: "暂无数据", inactive: "已停用",
};

export function endpoint(node: TopologyNode) {
  return node.topology_endpoint || node.endpoint_ips[0] || node.hostname || "未配置地址";
}

export function neighbor(pair: Relationship, id: number) {
  return pair.local_node_id === id ? pair.peer_node_id : pair.local_node_id;
}

function tunnel(link: TopologyEdge, pairId: string): Tunnel {
  const { tone, label } = linkQuality(link);
  const { latency, loss } = summarizeMonitors([link.local_monitor, link.peer_monitor]);
  const delay = latency == null ? (tone === "critical" ? "无响应" : "暂无延迟") : formatLatency(latency);
  const caption = loss == null ? label : `${delay} / ${formatLoss(loss)}`;
  return { link, pairId, tone, label, latency, loss, caption };
}

function relationship(edge: TopologyDisplayEdge): Relationship {
  const reading = topologyEdgeReading(edge);
  const tunnels = edge.links.map((link) => tunnel(link, edge.id));
  const failed = tunnels.filter((item) => item.tone === "critical").length;
  const warnings = tunnels.filter((item) => item.tone === "warning").length;
  // 可用线路的聚合指标仍沿用监测口径，另行标出不可达的成员，避免用备线掩盖故障。
  const partial = failed > 0 && reading.tone !== "critical";
  return {
    ...edge, ...reading, tunnels, failed, warnings,
    tone: partial ? "warning" : reading.tone,
    description: partial
      ? `${edge.link_count} 条链路中 ${failed} 条不可达，其余链路读数为${reading.caption.replace(/^\d+条链路 · /, "")}`
      : reading.description,
  };
}

export function pairCaption(pair: Relationship) {
  if (pair.failed && pair.tone !== "critical") return `${pair.failed}/${pair.link_count} 不可达`;
  return pair.caption;
}

export function compareIssues(a: Tunnel, b: Tunnel) {
  return Number(b.tone === "critical") - Number(a.tone === "critical")
    || (b.loss ?? -1) - (a.loss ?? -1)
    || (b.latency ?? -1) - (a.latency ?? -1)
    || a.link.id.localeCompare(b.link.id);
}

export function buildGraph(topology: TopologyResponse) {
  const byId = nodeMap(topology.nodes);
  const adjacent = new Map(topology.nodes.map((node) => [node.id, new Map<number, Relationship>()]));
  const pairs = groupTopologyEdges(topology.edges)
    .filter((e) => e.local_node_id !== e.peer_node_id && byId.has(e.local_node_id) && byId.has(e.peer_node_id))
    .map(relationship)
    .sort((a, b) => a.local_node_id - b.local_node_id || a.peer_node_id - b.peer_node_id);
  const byPair = new Map<string, Relationship>();
  const byLink = new Map<string, Tunnel>();
  const issues: Tunnel[] = [];
  for (const pair of pairs) {
    const { local_node_id: a, peer_node_id: b } = pair;
    byPair.set(pair.id, pair);
    adjacent.get(a)!.set(b, pair);
    adjacent.get(b)!.set(a, pair);
    for (const item of pair.tunnels) {
      byLink.set(item.link.id, item);
      if (item.tone === "critical" || item.tone === "warning") issues.push(item);
    }
  }
  issues.sort(compareIssues);
  const nodes = [...topology.nodes].sort((a, b) => adjacent.get(b.id)!.size - adjacent.get(a.id)!.size || a.id - b.id);
  // 指标每五秒可能变化，只有端点关系改变才重新布置。并行隧道共用一条几何路径。
  const structure = nodes.map((n) => n.id).join(",") + ":" + pairs.map((p) => p.id).join(",");
  return { nodes, pairs, adjacent, issues, byId, byPair, byLink, structure };
}

export type Graph = ReturnType<typeof buildGraph>;
