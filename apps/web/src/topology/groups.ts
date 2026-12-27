import { regionKey, regionLabel } from "../regions";
import type { TopologyNode } from "../types";
import type { TopologyTone } from "../topologyState";
import type { Graph, Relationship } from "./graph";

export const groupNames = {
  network: "按连接关系", region: "按地域", original: "按原始地域", carrier: "按运营商", tag: "按自定义标签",
};
export type GroupBy = keyof typeof groupNames;
export type NodeLabels = Record<number, { carrier: string; tag: string }>;

export function readLabels(key: string): NodeLabels {
  const result: NodeLabels = {};
  try {
    const data = JSON.parse(localStorage.getItem(key) || "{}");
    for (const [id, entry] of Object.entries(data)) {
      if (!Number.isSafeInteger(+id) || !entry || typeof entry !== "object") continue;
      const label = (field: unknown) => typeof field === "string" ? field.trim().slice(0, 40) : "";
      const carrier = "carrier" in entry ? label(entry.carrier) : "";
      const tag = "tag" in entry ? label(entry.tag) : "";
      if (carrier || tag) result[+id] = { carrier, tag };
    }
  } catch { /* 浏览器可以禁止本地存储，仍可在当前会话编辑。 */ }
  return result;
}

/** 根据无向邻接做局部模块度优化。固定遍历顺序，吞吐、告警和并行隧道不会影响归属。 */
function communities({ nodes, pairs, adjacent }: Graph) {
  const owner = new Map(nodes.map((node) => [node.id, node.id]));
  const weights = new Map(nodes.map((node) => [node.id, adjacent.get(node.id)!.size]));
  const total = pairs.length * 2;
  for (let pass = 0; pass < 16; pass++) {
    let changed = false;
    // 先安置只有一个邻居的节点，避免它们把核心节点从已有的组中拉走。
    for (let i = nodes.length - 1; i >= 0; i--) {
      const id = nodes[i].id;
      const neighbors = adjacent.get(id)!;
      if (!neighbors.size) continue;
      const previous = owner.get(id)!;
      const counts = new Map<number, number>();
      for (const peer of neighbors.keys()) {
        const group = owner.get(peer)!;
        counts.set(group, (counts.get(group) ?? 0) + 1);
      }
      weights.set(previous, weights.get(previous)! - neighbors.size);
      const score = (key: number) => (counts.get(key) ?? 0) * total - neighbors.size * weights.get(key)!;
      let best = previous;
      for (const key of counts.keys()) if (score(key) > score(best)) best = key;
      weights.set(best, weights.get(best)! + neighbors.size);
      owner.set(id, best);
      if (previous !== best) changed = true;
    }
    if (!changed) break;
  }
  // 两个相连的小组可能无法通过单点移动合并。整组移动时同样只接受正的模块度增量。
  for (let pass = 0; pass < 8; pass++) {
    const links = new Map<number, Map<number, number>>();
    for (const edge of pairs) {
      const a = owner.get(edge.local_node_id)!, b = owner.get(edge.peer_node_id)!;
      if (a === b) continue;
      const from = Math.min(a, b), to = Math.max(a, b);
      const outgoing = links.get(from) ?? new Map<number, number>();
      outgoing.set(to, (outgoing.get(to) ?? 0) + 1);
      links.set(from, outgoing);
    }
    const candidates = Array.from(links, ([a, outgoing]) => Array.from(outgoing, ([b, count]) => ({
      a, b, gain: count * total - weights.get(a)! * weights.get(b)!,
    }))).flat().sort((a, b) => b.gain - a.gain);
    const merged = new Map<number, number>();
    for (const { a, b, gain } of candidates) {
      if (gain <= 0) break;
      if (merged.has(a) || merged.has(b)) continue;
      merged.set(a, a);
      merged.set(b, a);
      weights.set(a, weights.get(a)! + weights.get(b)!);
    }
    if (!merged.size) break;
    for (const [id, key] of owner) owner.set(id, merged.get(key) ?? key);
  }
  return owner;
}

export type Bundle = {
  pairs: Relationship[];
  count: number;
  alarms: number;
  tone: TopologyTone;
};

export type Cluster = {
  key: string;
  name: string;
  members: TopologyNode[];
  inside: Bundle;
  outside: Bundle;
};

export type Crossing = Bundle & { from: Cluster; to: Cluster };

function bundle(): Bundle {
  return { pairs: [], count: 0, alarms: 0, tone: "inactive" };
}

function add(bundle: Bundle, pair: Relationship) {
  bundle.pairs.push(pair);
  bundle.count += pair.link_count;
  bundle.alarms += pair.failed + pair.warnings;
  const priority = { inactive: 0, healthy: 1, unknown: 2, warning: 3, critical: 4 };
  if (priority[pair.tone] > priority[bundle.tone]) bundle.tone = pair.tone;
}

export function groupNetwork(graph: Graph, by: GroupBy, labels: NodeLabels) {
  const auto = by === "network" ? communities(graph) : null;
  const groups = new Map<string, Cluster>();
  const owners = new Map<number, Cluster>();
  const crossing = new Map<string, Crossing>();
  for (const node of graph.nodes) {
    const linked = graph.adjacent.get(node.id)!.size > 0;
    const value = by === "network" ? (linked ? String(auto!.get(node.id)) : "")
      : by === "region" ? regionKey(node)
      : by === "original" ? node.region?.trim() : labels[node.id]?.[by];
    const key = by + ":" + (value ?? "");
    let group = groups.get(key);
    if (!group) {
      const name = by === "network" ? (linked ? node.name + " 组" : "独立节点")
        : by === "region" || by === "original" ? regionLabel(value ?? "")
        : value || (by === "carrier" ? "未设置运营商" : "未设置标签");
      group = { key, name, members: [], inside: bundle(), outside: bundle() };
      groups.set(key, group);
    }
    group.members.push(node);
    owners.set(node.id, group);
  }
  let crossCount = 0;
  for (const pair of graph.pairs) {
    const a = owners.get(pair.local_node_id)!;
    const b = owners.get(pair.peer_node_id)!;
    if (a === b) {
      add(a.inside, pair);
      continue;
    }
    add(a.outside, pair);
    add(b.outside, pair);
    const [from, to] = a.key < b.key ? [a, b] : [b, a];
    const key = JSON.stringify([from.key, to.key]);
    const line = crossing.get(key) ?? { from, to, ...bundle() };
    add(line, pair);
    crossing.set(key, line);
    crossCount += pair.link_count;
  }
  return { by, groups: Array.from(groups.values()), crossings: Array.from(crossing.values()), crossCount, owners };
}

export type Grouped = ReturnType<typeof groupNetwork>;
