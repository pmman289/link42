import { describe, expect, it } from "vitest";
import { layoutTopology, type Position } from "../topologyLayout";
import type { TopologyEdge, TopologyNode } from "../types";
import { through } from "./arrange";
import { buildGraph, pairCaption } from "./graph";
import { groupNetwork } from "./groups";

const nodes: TopologyNode[] = Array.from({ length: 19 }, (_, i) => ({
  id: i + 1, name: "节点 " + (i + 1), status: "online", hostname: null, region: i < 5 ? "西" : "东",
  endpoint_ips: [], topology_endpoint: null, agent_version: null, agent_platform: {},
  topology_x: null, topology_y: null, topology_locked: false,
}));

// 多个汇聚中心、末端分支、跨组连线和方向相反的并行链路。
const edges: TopologyEdge[] = "ab bc bd be bf bg cd de dh ei fj fg gf fk gi hi hl hk il ik im in io kp lq pr ps"
  .split(" ").map((code, i) => ({
    id: code, local_node_id: code.charCodeAt(0) - 96, peer_node_id: code.charCodeAt(1) - 96,
    protocol_type: "wireguard", protocol_label: "WireGuard", connection_ref: null,
    local_interface_name: "wg" + i, peer_interface_name: "wg" + i, local_interface_id: 2 * i, peer_interface_id: 2 * i + 1,
    local_status: "running", peer_status: "running", middleware_type: null, peer_monitor: null,
    local_monitor: {
      monitor_id: i, target_host: "192.0.2.5", last_latency_ms: code === "pr" ? null : 5, avg_latency_ms: 6,
      min_latency_ms: 4, max_latency_ms: 12, jitter_ms: .4, stability_score: 88, status: "healthy",
      sample_count: 10, last_checked_at: null, packet_loss: code === "pr" ? 1 : code === "fj" ? .02 : 0,
    },
  }));

function crosses(a: Position, b: Position, c: Position, d: Position) {
  const side = (p: Position, q: Position, r: Position) => (q.x - p.x) * (r.y - p.y) - (q.y - p.y) * (r.x - p.x);
  return side(a, b, c) * side(a, b, d) < 0 && side(c, d, a) * side(c, d, b) < 0;
}

describe("密集拓扑", () => {
  it("节点对、接口、邻接和逐隧道告警的口径分别保持一致", () => {
    const graph = buildGraph({ nodes, edges });
    expect(graph.byLink.size).toBe(27);
    expect(graph.pairs).toHaveLength(26);
    expect(graph.adjacent.get(9)?.size).toBe(8);
    expect(graph.adjacent.get(6)?.size).toBe(4);
    expect(graph.adjacent.get(7)?.get(6)?.link_count).toBe(2);
    expect(graph.issues.map((item) => item.link.id)).toEqual(["pr", "fj"]);
    expect(graph.structure).toBe(buildGraph({ nodes: [...nodes].reverse(), edges: [...edges].reverse() }).structure);
  });

  it("有可用备线时也能定位到真正断开的接口，忽略已暂停监测和无效端点", () => {
    const links = edges.map((edge) => edge.id === "gf" ? { ...edge, local_monitor: edges[25].local_monitor }
      : edge.id === "fj" ? { ...edge, local_monitor: { ...edge.local_monitor!, enabled: false } } : edge);
    const graph = buildGraph({ nodes, edges: [...links, { ...edges[25], peer_node_id: 500 }] });
    const pair = graph.adjacent.get(6)!.get(7)!;
    expect(pair.tone).toBe("warning");
    expect(pairCaption(pair)).toBe("1/2 不可达");
    expect(graph.byLink.get("gf")!.link.local_node_id).toBe(7);
    expect(graph.issues.map((t) => t.link.id).sort()).toEqual(["gf", "pr"]);
  });

  it("分组按真实隧道数统计组内、跨组和故障，所有节点只出现一次", () => {
    const graph = buildGraph({ nodes, edges });
    const labels = { 6: { carrier: "A", tag: "S" }, 7: { carrier: "B", tag: "S" } };
    for (const by of ["network", "region", "carrier", "tag"] as const) {
      const { groups, crossings, crossCount } = groupNetwork(graph, by, labels);
      expect(groups.length).toBeGreaterThan(1);
      expect(new Set(groups.flatMap((g) => g.members))).toHaveLength(19);
      const bundles = [...groups.map((g) => g.inside), ...crossings];
      expect(bundles.reduce((count, item) => count + item.count, 0)).toBe(27);
      expect(bundles.reduce((count, item) => count + item.alarms, 0)).toBe(2);
      expect(groups.reduce((count, item) => count + item.outside.count, 0)).toBe(crossCount * 2);
    }
    expect(groupNetwork(graph, "tag", labels).groups.find((g) => g.name === "S")?.inside.count).toBe(2);
    expect(groupNetwork(graph, "carrier", labels).crossings.find((c) => c.from.name === "A" && c.to.name === "B")?.count).toBe(2);
    const network = groupNetwork(graph, "network", {});
    expect(network.groups).toHaveLength(4);
    expect(network.crossCount).toBe(7);
    expect(groupNetwork(graph, "region", {}).groups.map((g) => g.members.length).sort((a, b) => a - b)).toEqual([5, 14]);
  });

  for (const portrait of [false, true]) {
    it(`大图${portrait ? "窄" : "宽"}屏排布不遗漏独立节点，不重叠或挤占手动坐标`, () => {
      const items = Array.from({ length: 96 }, (_, i) => ({
        id: i + 1, topology_x: i === 95 ? 420 : null, topology_y: i === 95 ? 260 : null,
      }));
      const mesh = items.slice(0, 90).flatMap(({ id }) => [1, 4, 11, 27].map((step) => ({
        local_node_id: id, peer_node_id: (id - 1 + step) % 90 + 1,
      })));
      const positions = layoutTopology(items, mesh, portrait);
      expect(positions[96]).toEqual({ x: 420, y: 260 });
      expect(layoutTopology(items.slice().reverse(), mesh.reverse(), portrait)).toEqual(positions);
      const points = Object.values(positions);
      expect(points).toHaveLength(96);
      for (const [i, point] of points.entries()) {
        expect(points.slice(i + 1).some((other) =>
          Math.abs(other.x - point.x) < (portrait ? 148 : 192) &&
          Math.abs(other.y - point.y) < (portrait ? 58 : 76))).toBe(false);
      }
    });

    it(`多中心${portrait ? "窄" : "宽"}屏排布减少交叉且不随轮询跳动`, () => {
      const position = layoutTopology(nodes, edges, portrait);
      expect(layoutTopology([...nodes].reverse(), [...edges].reverse(), portrait)).toEqual(position);
      const lines = buildGraph({ nodes, edges }).pairs.map((pair) =>
        [position[pair.local_node_id], position[pair.peer_node_id]]);
      const intersections = lines.flatMap(([a, b], i) =>
        lines.slice(i + 1).filter(([c, d]) => crosses(a, b, c, d)));
      const obstructions = lines.flatMap(([a, b]) => Object.values(position)
        .filter((p) => p !== a && p !== b && through(a, b, p, portrait ? 70 : 92, portrait ? 25 : 34)));
      expect([intersections.length, obstructions.length]).toEqual([0, 0]);
    });
  }
});
