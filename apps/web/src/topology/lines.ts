import type { Edge as FlowEdge, Node as FlowNode } from "@xyflow/react";
import type { NetworkEdgeData } from "../NetworkEdge";
import { layoutLabels } from "../topologyLabels";
import { formatLoss } from "../topologyState";
import { pairCaption, type Graph, type Relationship, type Tunnel } from "./graph";
import { routeLink, type Route } from "./routes";

export type Segment = { pairId: string; tunnelId?: string; route: Route };
export type Wire = FlowEdge<NetworkEdgeData>;

/** 以实际卡片中心作为坐标原点。放大后按稳定的接口 ID 顺序展开平行线。 */
export function routeNetwork(nodes: FlowNode[], pairs: Relationship[], split: boolean, isolate?: string) {
  const centers = nodes.map(({ position, id, width, height }) => ({
    id: Number(id), x: position.x + width! / 2, y: position.y + height! / 2,
  }));
  const byId = new Map(centers.map((point) => [point.id, point]));
  const routes: Segment[] = [];
  const radial = nodes.length > 7;
  for (const pair of pairs) {
    if (isolate && pair.id !== isolate && pair.local_node_id !== +isolate && pair.peer_node_id !== +isolate) continue;
    const a = byId.get(pair.local_node_id)!, b = byId.get(pair.peer_node_id)!;
    const separate = split && pair.link_count > 1;
    const ids = separate ? pair.links.map((link) => link.id).sort() : [undefined];
    const lane = isolate ? routes.length : undefined;
    ids.forEach((tunnelId, index) => {
      const offset = (index - (ids.length - 1) / 2) * Math.min(17, 40 / Math.max(1, ids.length - 1));
      const route = routeLink(a, b, centers, {
        width: nodes[0].width!, height: nodes[0].height!, radial, offset, pairCount: pairs.length, lane,
      });
      routes.push({ pairId: pair.id, tunnelId, route });
    });
  }
  return { routes, centers, radial };
}

export function wireCaption(pair: Relationship, tunnel: Tunnel | undefined, zoom: number, metrics: boolean) {
  const tone = tunnel?.tone ?? pair.tone;
  const multi = !tunnel && pair.link_count > 1;
  const count = multi ? `×${pair.link_count}` : "";
  const alert = tone === "critical" || tone === "warning";
  const failure = pair.failed && multi && pair.tone !== "critical";
  if (failure) return pairCaption(pair);
  if (!metrics || zoom < .5) return count;
  if (zoom < .8 && !alert) return count;
  if (tunnel) return `${tunnel.link.local_interface_name} · ${tunnel.caption}`;
  if (multi) return count + " · " + pair.caption.replace(/^\d+条链路 · /, "");
  if (zoom > 1.2) return `${pair.tunnels[0].link.local_interface_name} · ${pair.tunnels[0].caption}`;
  if (tone === "critical") return "丢包 " + formatLoss(pair.tunnels[0].loss);
  return pair.caption;
}

export function drawNetwork(
  graph: Graph, geometry: ReturnType<typeof routeNetwork>, zoom: number, compact: boolean,
  metrics: boolean, selected?: Tunnel,
): Wire[] {
  const lines = geometry.routes.map(({ pairId, tunnelId, route }) => {
    const pair = graph.byPair.get(pairId)!;
    const tunnel = tunnelId ? graph.byLink.get(tunnelId) : selected?.pairId === pairId ? selected : undefined;
    const tone = tunnel?.tone ?? pair.tone;
    const multi = !tunnel && pair.link_count > 1;
    const reading = tunnel ?? pair.tunnels[0];
    const brief = multi ? `×${pair.link_count}${pair.failed ? " !" : ""}` : tone === "critical" ? "不可达"
      : tone === "warning" && reading.loss ? formatLoss(reading.loss) : reading.caption;
    const caption = wireCaption(pair, tunnel, zoom, metrics);
    const priority = (tunnel === selected && selected ? 10 : 0) + (tone === "critical" ? 5 : multi ? 4 : tone === "warning" ? 3 : 1);
    return {
      id: tunnelId ? "tunnel-" + tunnelId : pairId, pair, route, tunnel, tone,
      local_node_id: pair.local_node_id, peer_node_id: pair.peer_node_id,
      link_count: multi ? pair.link_count : 1, caption, brief, priority,
    };
  });
  const labels = layoutLabels(geometry.centers.map((position) => ({ id: String(position.id), position })),
    lines, compact, geometry.radial, zoom);
  return lines.map(({ id, pair, route, tunnel, tone }) => {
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
      data: { pairId: pair.id, tunnelId: tunnel?.link.id, tone, caption, ratio: placement?.ratio, route },
    };
  });
}
