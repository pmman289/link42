import { describe, expect, it } from "vitest";
import { layoutLabels } from "./topologyLabels";

function node(id: number, x: number, y: number) {
  return { id: String(id), position: { x, y } };
}

function link(a: number, b: number, caption = "6ms / 0%") {
  return { id: `${a}-${b}`, local_node_id: a, peer_node_id: b, link_count: 1, caption };
}

describe("拓扑指标避让", () => {
  it("在连线相交时优先给短边留出中点，顺序不受轮询影响", () => {
    const items = [node(1, -500, 0), node(2, 500, 0), node(3, 0, -120), node(4, 0, 120)];
    const links = [link(1, 2), link(3, 4)];
    const labels = layoutLabels(items, links, false);
    expect(labels.get("3-4")?.ratio).toBe(.5);
    expect(labels.get("1-2")?.ratio).toBe(.4);
    expect(layoutLabels(items, links.reverse(), false)).toEqual(labels);
  });

  it("窄屏优先展示平行链路条数，空间用尽时不遮挡卡片", () => {
    const items = [node(1, 0, 0), node(2, 250, 0)];
    const links = [{ ...link(1, 2, "2条链路 · 45ms / 2.4%"), link_count: 2 }, link(1, 3)];
    expect(layoutLabels(items, links, true).get("1-2")?.text).toBe("2 条链路");
    expect(layoutLabels(items, links, false).size).toBe(0);
  });

  it("沿线避开处于连线中间的节点", () => {
    const items = [node(1, -500, 0), node(2, 500, 0), node(3, 0, 0)];
    expect(layoutLabels(items, [link(1, 2)], false).get("1-2")?.ratio).toBe(.3);
  });
});
