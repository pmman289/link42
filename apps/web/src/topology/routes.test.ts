import { describe, expect, it } from "vitest";
import { layoutLabels } from "../topologyLabels";
import { layoutTopology } from "../topologyLayout";
import { through } from "./arrange";
import { routeLink } from "./routes";

const start = { id: 1, x: 0, y: 0 };
const end = { id: 2, x: 800, y: 0 };
const middle = { id: 3, x: 400, y: 0 };
const routing = { width: 184, height: 68, radial: true };

describe("拓扑路径", () => {
  it("手动位置挡住直线时，圆角路线与标签一起绕开卡片", () => {
    const cards = [start, middle, end];
    for (const radial of [false, true]) {
      const route = routeLink(start, end, cards, { ...routing, radial });
      expect(route.path).toContain(" Q");
      expect(route.point(0).x).toBe(92);
      expect(route.point(1).x).toBe(708);
      expect(route.samples.some((p, i) => i > 0 && through(route.samples[i - 1], p, middle, 92, 34))).toBe(false);
      const labels = layoutLabels(cards.map((position) => ({ id: String(position.id), position })), [
        { id: "one", local_node_id: 1, peer_node_id: 2, caption: "3ms / 0%", link_count: 1, route },
      ], false, radial);
      const p = route.point(labels.get("one")!.ratio);
      expect(Math.abs(p.x - middle.x)).toBeGreaterThan(132);
    }
  });

  it("同一侧的通道已有长线时，换一侧绕过节点并保持两个真实端点", () => {
    const cards = [start, middle, end];
    const first = routeLink(start, end, cards, routing);
    const alternative = routeLink(start, end, cards, { ...routing, previous: [first] });
    expect(Math.abs(first.point(.5).y - alternative.point(.5).y)).toBeGreaterThan(11);
    expect(alternative.point(0).x).toBe(start.x);
    expect(alternative.point(1).x).toBe(end.x);
    expect(alternative.samples.some((p, i) => i && through(alternative.samples[i - 1], p, middle, 92, 34))).toBe(false);
  });

  it("并行隧道使用分开的路径，终点在卡片边缘", () => {
    const lines = [-8.5, 8.5].map((offset) => routeLink(start, end, [start, end], { ...routing, offset }));
    expect(lines[0].point(0)).toEqual({ x: 92, y: 8.5 });
    expect(lines[1].point(1)).toEqual({ x: 708, y: -8.5 });
    expect(lines[0].point(.5).y - lines[1].point(.5).y).toBe(17);
  });

  it("未显示数值的连线穿过中心时，标签沿原线换位", () => {
    const top = { id: 3, x: 400, y: -240 };
    const bottom = { id: 4, x: 400, y: 240 };
    const cards = [start, end, top, bottom];
    const data = cards.map((position) => ({ id: String(position.id), position }));
    const links = [
      { id: "one", local_node_id: 1, peer_node_id: 2, caption: "3ms / 0%", link_count: 1,
        route: routeLink(start, end, cards, routing) },
      { id: "two", local_node_id: 3, peer_node_id: 4, caption: "", link_count: 1,
        route: routeLink(top, bottom, cards, routing) },
    ];
    const labels = layoutLabels(data, links, false);
    expect(labels.get("one")?.ratio).toBe(.4);
    expect(labels.has("two")).toBe(false);
  });

  for (const portrait of [false, true]) {
    it.each([false, true])(`96 节点 384 对直连在${portrait ? "窄" : "宽"}屏上沿网格通道绕过卡片（地域拟合 %s）`, (geographic) => {
      const regions = ["欧洲", "香港", "东京", "广州", "北美", "杭州"];
      const nodes = Array.from({ length: 96 }, (_, i) => ({
        id: i + 1, topology_x: null, topology_y: null, region: geographic ? regions[i % regions.length] : null,
      }));
      const pairs = nodes.flatMap(({ id }) => [1, 5, 11, 27].map((step) => ({
        local_node_id: id, peer_node_id: (id - 1 + step) % nodes.length + 1,
      })));
      const positions = layoutTopology(nodes, pairs, portrait);
      const cards = nodes.map(({ id }) => ({ id, ...positions[id] }));
      const width = portrait ? 140 : 184, height = portrait ? 50 : 68;
      const blocked = pairs.filter(({ local_node_id: a, peer_node_id: b }) => {
        const { samples } = routeLink(cards[a - 1], cards[b - 1], cards, {
          width, height, radial: true, pairCount: pairs.length,
        });
        return cards.some((card) => card.id !== a && card.id !== b && samples.some((p, j) =>
          j > 0 && through(samples[j - 1], p, card, width / 2, height / 2)));
      });
      expect(blocked).toEqual([]);
    });
  }
});
