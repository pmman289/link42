import type { LinkMonitorSummary, TopologyDisplayEdge, TopologyEdge } from "./types";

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

export type TopologyMonitorSummary = Pick<LinkMonitorSummary,
  "enabled" | "last_success" | "last_latency_ms" | "packet_loss" | "sample_count">;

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

/** 旧主控不返回 enabled，只有明确暂停的方向才排除在实时读数外。 */
export function liveReading<T extends TopologyMonitorSummary>(summary: T | null | undefined): T | null {
  return summary && summary.enabled !== false && summary.sample_count > 0 ? summary : null;
}

export function monitoringPaused(edge: TopologyStateEdge): boolean {
  const { local_monitor: local, peer_monitor: peer } = edge;
  return !!(local || peer) && (!local || local.enabled === false) && (!peer || peer.enabled === false);
}

/** 旧主控的混合丢包摘要在缺少延迟时不能确定最后一次结果。 */
export function lastProbeSuccess(summary: TopologyMonitorSummary): boolean | null {
  if (!summary.sample_count) return null;
  if (summary.last_success != null) return summary.last_success;
  if (summary.last_latency_ms !== null || summary.packet_loss === 0) return true;
  return summary.packet_loss === 1 ? false : null;
}

export function probeReading(summary: TopologyMonitorSummary): string {
  const success = lastProbeSuccess(summary);
  if (success === false) return "无响应";
  if (success && summary.last_latency_ms === null) return "可达";
  return formatLatency(summary.last_latency_ms);
}

/** 计算单条拓扑链路的健康状态。 */
export function topologySingleEdgeTone(edge: TopologyStateEdge): TopologyTone {
  const sampledSummaries = [liveReading(edge.local_monitor), liveReading(edge.peer_monitor)].filter(
    (summary): summary is TopologyMonitorSummary => summary !== null,
  );

  // 监测可能走其他通道，只在没有启用方向的样本时参考隧道运行状态。
  if (sampledSummaries.length === 0) {
    if (monitoringPaused(edge)) return "inactive";
    if ([edge.local_status, edge.peer_status].every((status) => status === "stopped" || status === "stopping")) {
      return "inactive";
    }
    return "unknown";
  }

  // 只有所有已有样本的监测方向最近一次都失败时，才把线路视为真正断开。
  if (sampledSummaries.every((summary) => lastProbeSuccess(summary) === false)) return "critical";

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
  for (const summary of monitors) {
    const monitor = liveReading(summary);
    if (!monitor) continue;
    samples += monitor.sample_count;
    lost += monitor.packet_loss * monitor.sample_count;
    if (monitor.last_latency_ms !== null && lastProbeSuccess(monitor)) {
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

/** 可视标签和辅助说明共享同一次聚合，不能只用颜色区分波动和不可达。 */
export function topologyEdgeReading(edge: TopologyStateDisplayEdge) {
  const tone = topologyEdgeTone(edge);
  const prefix = edge.link_count > 1 ? `${edge.link_count}条链路 · ` : "";
  if (tone === "inactive" || tone === "unknown") {
    const paused = edge.links.every(monitoringPaused);
    const state = paused ? "已暂停" : tone === "inactive" ? "已停用" : "暂无数据";
    return { tone, latency: null, caption: prefix + state, description: prefix + state };
  }
  const { latency, loss } = summarizeMonitors(
    topologyOperationalLinks(edge).flatMap((link) => [link.local_monitor, link.peer_monitor]),
  );
  const status = { healthy: "正常", warning: "波动", critical: "不可达" }[tone];
  const delay = latency === null ? "无延迟读数" : `延迟 ${formatLatency(latency)}`;
  return {
    tone, latency, caption: `${prefix}${formatLatency(latency)} / ${formatLoss(loss)}`,
    description: `${prefix}${status}，${delay}，丢包率 ${formatLoss(loss)}`,
  };
}
