import type { TopologyDisplayEdge, TopologyEdge } from "./types";

/** 按无向节点对合并线路，保留每条线路的真实端点方向。 */
export function groupTopologyEdges(edges: TopologyEdge[]): TopologyDisplayEdge[] {
  const groups = new Map<string, TopologyEdge[]>();
  for (const edge of edges) {
    const [first, second] = [edge.local_node_id, edge.peer_node_id].sort((left, right) => left - right);
    const key = `${first}:${second}`;
    const links = groups.get(key);
    if (links) links.push(edge);
    else groups.set(key, [edge]);
  }
  return Array.from(groups.entries()).map(([key, links]) => {
    const [localNodeId, peerNodeId] = key.split(":").map(Number);
    const firstLink = links[0];
    return {
      ...firstLink,
      id: `nodes-${localNodeId}-${peerNodeId}`,
      local_node_id: localNodeId,
      peer_node_id: peerNodeId,
      link_count: links.length,
      links,
    };
  });
}

export type TopologyTone = "healthy" | "warning" | "critical" | "inactive" | "unknown";

export type TopologyMonitorSummary = {
  last_latency_ms: number | null;
  packet_loss: number;
  sample_count: number;
};

export type TopologyStateEdge = {
  local_status: string;
  peer_status: string;
  local_monitor: TopologyMonitorSummary | null;
  peer_monitor: TopologyMonitorSummary | null;
};

export type TopologyStateDisplayEdge = TopologyStateEdge & {
  link_count: number;
  links: TopologyStateEdge[];
};

/** 计算单条拓扑链路的健康状态。 */
export function topologySingleEdgeTone(edge: TopologyStateEdge): TopologyTone {
  const summaries = [edge.local_monitor, edge.peer_monitor].filter(
    (summary): summary is TopologyMonitorSummary => summary !== null,
  );
  const sampledSummaries = summaries.filter((summary) => summary.sample_count > 0);

  // 监测摘要是链路质量的主要事实来源：只要还有样本就如实展示，
  // 不能因为 WireGuard 隧道处于 stopped/stopping 就把已有数据屏蔽成灰色。
  // runtime_status 只在完全没有样本时用来区分「主动关闭」和「状态未知」。
  if (sampledSummaries.length === 0) {
    if ([edge.local_status, edge.peer_status].every((status) => status === "stopped" || status === "stopping")) {
      return "inactive";
    }
    return "unknown";
  }

  // 只有所有已有样本的监测方向最近一次都失败时，才把线路视为真正断开。
  const hasReachableSample = sampledSummaries.some((summary) => typeof summary.last_latency_ms === "number");
  if (!hasReachableSample) return "critical";

  // 历史丢包和高延迟说明线路质量下降，但当前仍可达，因此显示为黄色告警。
  if (
    sampledSummaries.some(
      (summary) => summary.packet_loss > 0 || (typeof summary.last_latency_ms === "number" && summary.last_latency_ms > 300),
    )
  ) {
    return "warning";
  }
  return "healthy";
}

/** 返回用于拓扑状态和监测摘要的链路，主动关闭或完全不可达链路不污染可用链路数据。 */
export function topologyOperationalLinks(edge: TopologyStateDisplayEdge): TopologyStateEdge[] {
  const activeLinks = edge.links.filter((link) => topologySingleEdgeTone(link) !== "inactive");
  if (activeLinks.length === 0) return edge.links;

  const usableLinks = activeLinks.filter((link) => topologySingleEdgeTone(link) !== "critical");
  return usableLinks.length > 0 ? usableLinks : activeLinks;
}

/** 汇总多条合并链路后的拓扑健康状态，并优先保留仍可用的链路状态。 */
export function topologyEdgeTone(edge: TopologyStateDisplayEdge): TopologyTone {
  const tones = edge.links.map(topologySingleEdgeTone).filter((tone) => tone !== "inactive");
  if (tones.length === 0) return "inactive";
  if (tones.includes("warning")) return "warning";
  if (tones.includes("healthy")) return "healthy";
  if (tones.every((tone) => tone === "critical")) return "critical";
  return "unknown";
}

/** 双向采样的最新延迟仅计算成功方向。丢包率按各方向样本数加权。 */
export function summarizeMonitors(monitors: (TopologyMonitorSummary | null)[]) {
  let samples = 0;
  let lost = 0;
  let readings = 0;
  let latency = 0;
  for (const monitor of monitors) {
    if (!monitor || monitor.sample_count <= 0) continue;
    samples += monitor.sample_count;
    lost += monitor.packet_loss * monitor.sample_count;
    if (monitor.last_latency_ms !== null) {
      readings++;
      latency += monitor.last_latency_ms;
    }
  }
  return {
    latency: readings ? latency / readings : null,
    loss: samples ? lost / samples : null,
    samples,
    readings,
  };
}

/** 格式化延迟标签，缺少可达样本时显示占位符。 */
export function formatLatency(value: number | null | undefined): string {
  if (typeof value !== "number" || !Number.isFinite(value)) return "--";
  return value > 0 && value < 1 ? "<1ms" : `${Math.round(value)}ms`;
}

/** 格式化丢包标签，缺少监测样本时显示占位符。 */
export function formatLoss(value: number | null | undefined): string {
  if (typeof value !== "number" || !Number.isFinite(value)) return "--";
  if (value === 0) return "0%";
  if (value < 0.0001) return "<0.01%";
  if (value > 0.999 && value < 1) return ">99.9%";
  return `${(value * 100).toFixed(value < 0.01 ? 2 : 1)}%`;
}

/** 生成合并拓扑边的延迟和丢包摘要，忽略完全不可达的备用链路。 */
export function topologyEdgeSummary(edge: TopologyStateDisplayEdge): string {
  if (topologyEdgeTone(edge) === "inactive") return `${edge.link_count > 1 ? `${edge.link_count}条链路 · ` : ""}-- / --`;

  const { latency, loss } = summarizeMonitors(
    topologyOperationalLinks(edge).flatMap((link) => [link.local_monitor, link.peer_monitor]),
  );
  const prefix = edge.link_count > 1 ? `${edge.link_count}条链路 · ` : "";
  return `${prefix}${formatLatency(latency)} / ${formatLoss(loss)}`;
}
