import type { Edge as FlowEdge, Node as FlowNode } from "@xyflow/react";
import type { NetworkEdgeData } from "../NetworkEdge";
import { type areaHeadings, layoutLabels } from "../topologyLabels";
import { formatLatency, formatLoss } from "../topologyState";
import { pairCaption, type Graph, type Relationship, type Tunnel } from "./graph";
import { routeLink, type Route } from "./routes";

export type Segment = { pairId: string; tunnelId?: string; route: Route };
export type Wire = FlowEdge<NetworkEdgeData>;

/** 以实际卡片中心作为坐标原点。放大后按稳定的接口 ID 顺序展开平行线。 */
export function routeNetwork(nodes: FlowNode[], pairs: Relationship[], split: boolean, isolate?: string, geographic = false) {
  const centers = nodes.map(({ position, id, width, height }) => ({
    id: Number(id), x: position.x + width! / 2, y: position.y + height! / 2,
  }));
  const byId = new Map(centers.map((point) => [point.id, point]));
  const routes: Segment[] = [];
  const radial = nodes.length > 7;
  const previous: Route[] | undefined = geographic && !split && pairs.length <= 72 ? [] : undefined;
  for (const pair of pairs) {
    if (isolate && pair.id !== isolate && pair.local_node_id !== +isolate && pair.peer_node_id !== +isolate) continue;
    const a = byId.get(pair.local_node_id)!, b = byId.get(pair.peer_node_id)!;
    const separate = split && pair.link_count > 1;
    const ids = separate ? pair.links.map((link) => link.id).sort() : [undefined];
    const lane = isolate ? routes.length : undefined;
    ids.forEach((tunnelId, index) => {
      const offset = (index - (ids.length - 1) / 2) * Math.min(17, 40 / Math.max(1, ids.length - 1));
      const route = routeLink(a, b, centers, {
        width: nodes[0].width!, height: nodes[0].height!, radial, offset, pairCount: pairs.length, lane, previous,
      });
      previous?.push(route);
      routes.push({ pairId: pair.id, tunnelId, route });
    });
  }
  return { routes, centers, radial };
}

// 紧凑标签保留延迟；成对线路有故障时仍须标出失效数，不能只显示备线的读数。
function wireCaption(pair: Relationship, tunnel: Tunnel | undefined, zoom: number, metrics: boolean, many: boolean) {
  const reading = tunnel ?? pair;
  const multi = !tunnel && pair.link_count > 1;
  const count = multi ? `×${pair.link_count}` : "";
  const partial = multi && pair.failed > 0 && pair.tone !== "critical";
  if (!metrics) return { caption: partial ? pairCaption(pair) : count };
  const delay = reading.latency == null ? "" : formatLatency(reading.latency);
  if (partial) {
    const brief = pairCaption(pair);
    return { caption: delay ? brief + " · " + delay : brief, brief, stacked: delay ? brief + "\n" + delay : undefined };
  }
  const critical = reading.tone === "critical";
  const summary = critical ? "不可达" : delay || reading.caption.replace(/^\d+条链路 · /, "");
  const brief = count ? count + " " + summary : summary;
  // 密集概览保留每条正常线路的延迟，零丢包留给详情和放大后的接口视图。
  if ((zoom < .8 || (many && zoom <= 1.2)) && reading.tone === "healthy") return { caption: brief };
  if (tunnel || (zoom > 1.2 && !multi)) {
    const item = tunnel ?? pair.tunnels[0];
    return { caption: `${item.link.local_interface_name} · ${item.caption}`, brief };
  }
  if (critical && !multi) return { caption: "丢包 " + formatLoss(pair.tunnels[0].loss), brief };
  return { caption: multi ? count + " · " + pair.caption.replace(/^\d+条链路 · /, "") : pair.caption, brief };
}

export function drawNetwork(
  graph: Graph, geometry: ReturnType<typeof routeNetwork>, zoom: number, compact: boolean,
  metrics: boolean, selected?: Tunnel, headings?: ReturnType<typeof areaHeadings>,
): Wire[] {
  const lines = geometry.routes.map(({ pairId, tunnelId, route }) => {
    const pair = graph.byPair.get(pairId)!;
    const tunnel = tunnelId ? graph.byLink.get(tunnelId) : selected?.pairId === pairId ? selected : undefined;
    const tone = tunnel?.tone ?? pair.tone;
    const multi = !tunnel && pair.link_count > 1;
    const { caption, brief, stacked } = wireCaption(pair, tunnel, zoom, metrics, geometry.radial);
    const priority = (tunnel === selected && selected ? 10 : 0) + (tone === "critical" ? 5 : multi ? 4 : tone === "warning" ? 3 : 1);
    return {
      id: tunnelId ? "tunnel-" + tunnelId : pairId, pair, route, tunnel, tone,
      local_node_id: pair.local_node_id, peer_node_id: pair.peer_node_id,
      link_count: multi ? pair.link_count : 1, caption, brief, stacked, priority,
    };
  });
  const labels = layoutLabels(geometry.centers.map((position) => ({ id: String(position.id), position })),
    lines, compact, geometry.radial, zoom, headings);
  return lines.map(({ id, pair, route, tunnel, tone, caption: readout }) => {
    const placement = labels.get(id);
    const description = tunnel
      ? `${tunnel.link.protocol_label} ${tunnel.link.local_interface_name} ↔ ${tunnel.link.peer_interface_name}，${tunnel.label}，${tunnel.caption}`
      : pair.description;
    const source = tunnel?.link.local_node_id ?? pair.local_node_id;
    const target = tunnel?.link.peer_node_id ?? pair.peer_node_id;
    const caption = `${graph.byId.get(source)!.name} ↔ ${graph.byId.get(target)!.name} · ${description}`;
    return {
      id, source: String(pair.local_node_id), target: String(pair.peer_node_id),
      sourceHandle: "center", targetHandle: "center", type: "network",
      label: placement?.text, animated: false, className: `topologyEdge ${tone}`,
      ariaLabel: caption + "。按 Enter 打开连接详情，空格锁定连接。", ariaRole: "button",
      data: { pairId: pair.id, tunnelId: tunnel?.link.id, tone, caption, readout,
        ratio: placement?.ratio, offset: placement?.offset, route },
    };
  });
}
