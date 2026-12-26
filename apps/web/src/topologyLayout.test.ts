import { describe, expect, it } from "vitest";
import { COMPACT_HEIGHT, COMPACT_WIDTH, layoutTopology, NODE_HEIGHT, NODE_WIDTH } from "./topologyLayout";

function nodes(count: number) {
  return Array.from({ length: count }, (_, i) => ({ id: i + 1, topology_x: null, topology_y: null }));
}

function edge(local_node_id: number, peer_node_id: number) {
  return { local_node_id, peer_node_id };
}

describe("拓扑自动布局", () => {
  for (const portrait of [false, true]) {
    for (const hub of [false, true]) {
      it(`${portrait ? "窄屏" : "宽屏"}下的${hub ? "星形" : "普通"}布局中卡片互不遮挡`, () => {
        for (let size = 1; size <= 32; size++) {
          const items = nodes(size);
          const edges = hub ? items.slice(1).map((node) => edge(1, node.id)) : [];
          const positions = Object.values(layoutTopology(items, edges, portrait));
          const compact = portrait && size > 2;
          const width = compact ? COMPACT_WIDTH : NODE_WIDTH;
          const height = compact ? COMPACT_HEIGHT : NODE_HEIGHT;
          expect(positions).toHaveLength(size);
          for (const [i, point] of positions.entries()) {
            const overlap = positions.slice(i + 1).filter((other) =>
              Math.abs(point.x - other.x) < width + 8 && Math.abs(point.y - other.y) < height + 8);
            expect(overlap, `共 ${size} 个节点，第 ${i + 1} 个节点与其他卡片相交`).toEqual([]);
          }
        }
      });
    }
  }

  it("高连接度的节点在密集星形网络中保持居中，各边可单独辨认", () => {
    const items = nodes(19);
    const links = items.slice(1).map((node) => edge(node.id, 1));
    for (const portrait of [false, true]) {
      const { 1: hub, ...leaves } = layoutTopology(items, links, portrait);
      const angles = Object.values(leaves).map(({ x, y }) => Math.atan2(y - hub.y, x - hub.x));
      expect(new Set(angles).size).toBe(18);
      expect(hub).toEqual({ x: 420, y: 260 });
    }
  });

  it("保留已存坐标，包括原点和负数", () => {
    const items = [...nodes(4), { id: 8, topology_x: 0, topology_y: -52 }];
    expect(layoutTopology(items, [], true)[8]).toEqual({ x: 0, y: -52 });
    expect(layoutTopology(items, [edge(8, 1), edge(8, 2), edge(3, 8)])[8]).toEqual({ x: 0, y: -52 });
  });

  it("已保存位置占用其他节点的默认位置时，只移动发生冲突的自动节点", () => {
    const items = nodes(4);
    const links = [edge(1, 2), edge(1, 3), edge(1, 4)];
    const initial = layoutTopology(items, links);
    const pinned = { ...items[1], topology_x: initial[1].x, topology_y: initial[1].y };
    const layout = layoutTopology([items[0], pinned, ...items.slice(2)], links);
    expect(layout).toEqual({ ...initial, 1: initial[2], 2: initial[1] });
  });

  it("手动坐标同时覆盖多个预设位置时，剩余卡片不交叠", () => {
    const items = nodes(7);
    const links = items.slice(1).map((node) => edge(1, node.id));
    const initial = layoutTopology(items, links);
    const pinned = { ...items[1], topology_x: initial[2].x, topology_y: (initial[2].y + initial[3].y) / 2 };
    const layout = layoutTopology([items[0], pinned, ...items.slice(2)], links);
    expect(layout[2]).toEqual({ x: pinned.topology_x, y: pinned.topology_y });
    expect(layout[3].y).toBeGreaterThan(Math.max(...Object.values(initial).map((item) => item.y)));
  });

  it("中心由互联节点数决定，不受平行链路、反向采集、无效端点或轮询顺序影响", () => {
    const items = nodes(5);
    const edges = [edge(3, 1), edge(3, 2), edge(4, 3)];
    const layout = layoutTopology(items, edges);
    expect(layout[3]).toEqual({ x: 420, y: 260 });
    expect(layoutTopology([...items].reverse(), [edge(1, 3), edge(1, 1), edge(1, 9), ...edges, ...edges])).toEqual(layout);
    expect(items.map((item) => item.id)).toEqual([1, 2, 3, 4, 5]);
    expect(layoutTopology([], [])).toEqual({});
  });
});
