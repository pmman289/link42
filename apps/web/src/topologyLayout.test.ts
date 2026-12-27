import { describe, expect, it } from "vitest";
import { COMPACT_HEIGHT, COMPACT_WIDTH, layoutTopology, NODE_HEIGHT, NODE_WIDTH, planTopology } from "./topologyLayout";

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

describe("全网地域拟合", () => {
  const located = (...places: (string | null)[]) => nodes(places.length).map((item, i) => ({ ...item, region: places[i] }));
  const sample = located("家庭", "上海", "长沙", "广州", "重庆", "东京", "日本", "香港", "香港", "欧洲",
    "香港", "香港", "香港", "香港", "香港", "欧洲", "香港", "欧洲", "欧洲");
  const links = "ab bc bd be bf bg cd de dh ei fj fg gf fk gi hi hl hk il ik im in io kp lq pr ps"
    .split(" ").map((pair) => edge(pair.charCodeAt(0) - 96, pair.charCodeAt(1) - 96));

  for (const portrait of [false, true]) {
    it(`在${portrait ? "竖屏" : "横屏"}中保留所有节点，按相对方位划分范围，刷新不漂移`, () => {
      const { positions, areas, canFit } = planTopology(sample, links, portrait);
      expect(canFit).toBe(true);
      expect(Object.keys(positions)).toHaveLength(19);
      expect(areas.map((area) => area.name).sort()).toEqual(["日本", "内地", "欧洲", "未定位", "香港"].sort());
      const area = (name: string) => areas.find((item) => item.name === name)!;
      expect(area("欧洲").x + area("欧洲").width).toBeLessThan(area("内地").x);
      expect(area("内地").x + area("内地").width).toBeLessThan(area("日本").x);
      expect(area("内地").y + area("内地").height).toBeLessThan(area("香港").y);
      expect(positions[2].x).toBeGreaterThan(positions[5].x);
      expect(positions[2].y).toBeLessThan(positions[4].y);
      const width = portrait ? COMPACT_WIDTH : NODE_WIDTH, height = portrait ? COMPACT_HEIGHT : NODE_HEIGHT;
      for (const item of areas) {
        const inside = Object.values(positions).filter((p) => p.x >= item.x && p.y >= item.y &&
          p.x + width <= item.x + item.width && p.y + height <= item.y + item.height);
        expect(inside).toHaveLength(item.count);
      }
      const reversed = layoutTopology([...sample].reverse(), [...links].reverse(), portrait);
      expect(reversed).toEqual(positions);
    });

    it(`多地域大图${portrait ? "竖屏" : "横屏"}中卡片和分区不重叠`, () => {
      const regions = ["北京", "纽约", "香港", "成都", "东京", "柏林", "新加坡", "多伦多", "旧标签", null];
      for (const size of [5, 17, 37, 96, 191]) {
        const items = located(...Array.from({ length: size }, (_, i) => regions[i % regions.length]));
        const { positions, areas } = planTopology(items, [], portrait);
        expect(areas.reduce((count, area) => count + area.count, 0)).toBe(size);
        const points = Object.values(positions);
        for (const [i, a] of points.entries()) {
          expect(points.slice(i + 1).some((b) =>
            Math.abs(a.x - b.x) < (portrait ? COMPACT_WIDTH : NODE_WIDTH) + 8 &&
            Math.abs(a.y - b.y) < (portrait ? COMPACT_HEIGHT : NODE_HEIGHT) + 8)).toBe(false);
        }
        for (const [i, a] of areas.entries()) {
          expect(areas.slice(i + 1).some((b) => a.x < b.x + b.width && b.x < a.x + a.width &&
            a.y < b.y + b.height && b.y < a.y + a.height)).toBe(false);
        }
      }
    });
  }

  it("同一大区内用城市方位，旧别名也可以识别", () => {
    const items = located("  Shanghai ", "重庆市", "广州市", "北京");
    const { positions, areas } = planTopology(items, []);
    expect(areas.map((area) => area.name)).toEqual(["内地"]);
    expect(positions[1].x).toBeGreaterThan(positions[2].x);
    expect(positions[4].y).toBeLessThan(positions[3].y);
    expect(layoutTopology(located("上海", "重庆", "广州", "北京"), [])).toEqual(positions);
  });

  it("竖屏为南侧节点密集的区域分配完整行，西侧分区无需贯穿整幅画布", () => {
    const { areas } = planTopology(sample, links, true);
    const west = areas.find((area) => area.name === "欧洲")!;
    const south = areas.find((area) => area.name === "香港")!;
    expect(west.y + west.height).toBeLessThan(south.y);
    expect(south.width).toBeGreaterThan(2 * west.width);
  });

  it("只有一种方位时不推测其他地域。可以显式改按连接布局", () => {
    const plain = located("  东京  ", "Tokyo", "家庭", null, "未知机房", "__proto__");
    expect(planTopology(plain, []).canFit).toBe(false);
    expect(layoutTopology(plain, [])).toEqual(layoutTopology(nodes(plain.length), []));
    const { positions, areas, canFit } = planTopology(sample, links, false, false);
    expect(canFit).toBe(true);
    expect(areas).toEqual([]);
    expect(positions).toEqual(layoutTopology(nodes(sample.length), links));
  });

  it("地理拟合及切换排布均不覆盖手动坐标", () => {
    const items = [...sample, { id: 20, topology_x: 0, topology_y: -123, region: "Tokyo" }];
    for (const enabled of [true, false]) {
      const { positions, areas } = planTopology(items, links, false, enabled);
      expect(positions[20]).toEqual({ x: 0, y: -123 });
      if (enabled) {
        expect(areas.some((area) => area.name === "日本")).toBe(false);
        expect(areas.some((area) => area.name === "香港")).toBe(true);
      } else expect(areas).toEqual([]);
    }
  });

  it("两个大区的节点也按主方向排布", () => {
    expect(layoutTopology(located("欧洲", "香港"), [])[1].x).toBeLessThan(layoutTopology(located("欧洲", "香港"), [])[2].x);
    const { 1: mainland, 2: hk } = layoutTopology(located("上海", "HK"), []);
    expect(mainland.y).toBeLessThan(hk.y);
  });
});
