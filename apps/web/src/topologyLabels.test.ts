import { describe, expect, it } from "vitest";
import { curvePoint, linkCurve } from "./topologyCurves";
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

  it("连线停在卡片边界，曲线和指标一起跟随拖动后的端点", () => {
    const from = { x: 0, y: 0 };
    const to = { x: 400, y: -100 };
    const curve = linkCurve(from, to, 180, 70);
    expect(curve.a).toEqual({ x: 90, y: 0 });
    expect(curve.d).toEqual({ x: 310, y: -100 });
    expect(curvePoint(curve, .5)).toEqual({ x: 200, y: -50 });
    expect(curvePoint(curve, .75)).toEqual(curvePoint(linkCurve(to, from, 180, 70), .25));
    expect(linkCurve(from, { x: 10, y: 20 }, 180, 70).docked).toBe(false);
  });

  it("沿线避开处于连线中间的节点", () => {
    const items = [node(1, -500, 0), node(2, 500, 0), node(3, 0, 0)];
    expect(layoutLabels(items, [link(1, 2)], false).get("1-2")?.ratio).toBe(.3);
  });
});
