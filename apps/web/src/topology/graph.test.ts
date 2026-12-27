import { describe, expect, it } from "vitest";
import { layoutTopology, type Position } from "../topologyLayout";
import type { TopologyEdge, TopologyNode } from "../types";
import { through } from "./arrange";
import { buildGraph, pairCaption } from "./graph";
import { groupNetwork } from "./groups";
import { drawNetwork, routeNetwork } from "./lines";
import { fitRegionGroups } from "./regionLayout";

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
  it("全网正常链路优先显示延迟，放大可读接口和丢包，波动链路保留丢包信息", () => {
    const graph = buildGraph({ nodes, edges: edges.filter((e) => ["ab", "fj"].includes(e.id)) });
    const cards = nodes.map(({ id }) => ({
      id: String(id), data: {}, position: { x: (id - 1) % 4 * 550, y: Math.floor((id - 1) / 4) * 280 },
      width: 184, height: 68,
    }));
    const shape = routeNetwork(cards, graph.pairs, false);
    const overview = drawNetwork(graph, shape, 1, false, true);
    expect(overview.find((e) => e.data?.tone === "healthy")?.label).toBe("5ms");
    expect(overview.find((e) => e.data?.tone === "warning")?.label).toBe("5ms / 2.0%");
    expect(drawNetwork(graph, shape, 1.3, false, true)
      .find((e) => e.data?.tone === "healthy")?.label).toBe("wg0 · 5ms / 0%");
  });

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

  it("缩放到最小时仍默认显示每对链路的真实读数，眼睛开关独立控制指标", () => {
    const [direct, reverse] = edges.filter((e) => e.id === "fg" || e.id === "gf");
    const items = nodes.filter((n) => n.id === 6 || n.id === 7);
    const cards = items.map(({ id }, index) => ({
      id: String(id), data: {}, position: { x: index * 530, y: 0 }, width: 184, height: 68,
    }));
    const label = (edges: TopologyEdge[], metrics = true) => {
      const graph = buildGraph({ nodes: items, edges });
      const geometry = routeNetwork(cards, graph.pairs, false);
      return drawNetwork(graph, geometry, .28, false, metrics)[0].label;
    };
    const failed = { ...reverse, local_monitor: edges.find((e) => e.id === "pr")!.local_monitor };
    expect(label([direct])).toBe("5ms");
    expect(label([direct], false)).toBeUndefined();
    expect(label([direct, reverse])).toBe("×2 5ms");
    expect(label([direct, reverse], false)).toBe("×2");
    expect(label([failed])).toBe("丢包 100.0%");
    expect(label([direct, failed])).toBe("1/2 不可达 · 5ms");
    expect(label([{ ...direct, local_monitor: null }])).toBe("暂无数据");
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
    for (const by of ["network", "region", "original", "carrier", "tag"] as const) {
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

  it("19 节点按原地域自动归成 4 组，保留组内故障和并行链路，宽屏按相对方位排列", () => {
    const regions = ["杭州", "上海", "长沙", "广州", "深圳", "东京", "大阪", "HK", "香港", "德国",
      "Hong Kong", "香港", "香港", "香港", "香港", "英国", "香港", "法国", "德国"];
    const graph = buildGraph({ nodes: nodes.map((node, i) => ({ ...node, region: regions[i] })), edges });
    const original = groupNetwork(graph, "original", {});
    expect(original.groups).toHaveLength(new Set(regions).size);
    expect(original.owners.get(6)?.name).toBe("东京");
    const data = groupNetwork(graph, "region", {});
    expect(data.groups).toHaveLength(4);
    expect(data.crossCount).toBe(8);
    expect(data.crossings).toHaveLength(5);
    expect(data.owners.get(6)?.inside.count).toBe(2);
    expect(data.owners.get(18)?.inside.alarms).toBe(1);
    expect(data.owners.get(6)?.outside.alarms).toBe(1);
    expect(data.groups.reduce((sum, g) => sum + g.inside.count, 0)).toBe(19);
    const slots = [{ x: 230, y: 65 }, { x: 870, y: 65 }, { x: 230, y: 203 }, { x: 870, y: 203 }];
    const layout = fitRegionGroups(data, 1100, slots, 198, 268)!;
    const position = (name: string) => layout.positions[data.groups.findIndex((g) => g.name === name)];
    expect(position("欧洲").x).toBeLessThan(position("内地").x);
    expect(position("日本").x).toBeGreaterThan(position("内地").x);
    expect(position("香港").y).toBeGreaterThan(position("内地").y);
    expect(fitRegionGroups(original, 1100, slots, 198, 268)).toBeNull();
    for (const { from, to } of data.crossings) {
      for (const other of data.groups.filter((g) => g !== from && g !== to)) {
        expect(through(position(from.name), position(to.name), position(other.name), layout.w / 2, 41)).toBe(false);
      }
    }
    expect(graph.byId.get(1)?.region).toBe("杭州");
  });

  it("不为单一地域和未识别的名称推测方位，超过六组跳过排列搜索", () => {
    const diagram = (places: (string | null)[]) => {
      const graph = buildGraph({ nodes: places.map((region, i) => ({ ...nodes[i], region })), edges: [] });
      const data = groupNetwork(graph, "region", {});
      const slots = data.groups.map((_, i) => ({ x: 100 + i % 3 * 300, y: 60 + Math.floor(i / 3) * 150 }));
      return fitRegionGroups(data, 900, slots, 185, 270);
    };
    expect(diagram(["HK", "香港"])).toBeNull();
    expect(diagram(["香港", "家庭网络", "沪日专线", null])).toBeNull();
    const places = ["日本", "香港", "新加坡", "美国", "法国", "内地"];
    const layout = diagram(places)!;
    expect(layout.positions).toHaveLength(6);
    expect(new Set(layout.positions)).toHaveLength(6);
    expect(diagram(places)).toEqual(layout);
    expect(diagram([...places, "韩国"])).toBeNull();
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
