import { describe, expect, it } from "vitest";
import { NODE_HEIGHT, NODE_WIDTH } from "../topologyLayout";
import { canvasSpacing } from "./spacing";

const card = { width: NODE_WIDTH, height: NODE_HEIGHT };
const wide = { width: 2560, height: 1119 };
const slots = Array.from({ length: 19 }, (_, i) => ({ x: (i % 5) * 306, y: Math.floor(i / 5) * 162 }));

describe("拓扑画布间距", () => {
  it("大屏分别利用横向和纵向余量，存储坐标可在两种窗口间往返", () => {
    const full = canvasSpacing(slots, wide, card);
    const panel = canvasSpacing(slots, { width: 1100, height: 625 }, card);
    expect(full.sx).toBeGreaterThan(1.6);
    expect(full.sy).toBeGreaterThan(1.6);
    expect(full.sx).toBeGreaterThan(panel.sx);
    expect(full.sy).toBeGreaterThan(panel.sy);
    for (const p of [{ x: 0, y: -127.5 }, { x: 1924, y: 313 }, ...slots]) {
      const saved = full.restore(p);
      const after = full.project(panel.restore(panel.project(saved)));
      expect(after.x).toBeCloseTo(p.x);
      expect(after.y).toBeCloseTo(p.y);
    }
  });

  it("小图、空画布和单列布局都给出有限的比例，窄屏不会压缩原有间距", () => {
    const plain = { sx: 1, sy: 1 };
    expect(canvasSpacing([], wide, card)).toMatchObject(plain);
    expect(canvasSpacing(slots.slice(0, 3), wide, card)).toMatchObject(plain);
    expect(canvasSpacing(slots, { width: 0, height: 0 }, card)).toMatchObject(plain);
    const column = slots.map((_, i) => ({ x: 0, y: i * 150 }));
    const spacing = canvasSpacing(column, { width: 390, height: 670 }, card);
    expect(spacing.sx).toBe(1);
    expect(spacing.sy).toBeGreaterThanOrEqual(1);
    expect(Number.isFinite(spacing.sy)).toBe(true);
  });

  it("区域标题跟随实际成员，单节点区域不占满空列", () => {
    const spacing = canvasSpacing(slots, wide, card);
    const region = { name: "未定位", x: 0, y: 0, width: 280, height: 580, count: 1 };
    const saved = { x: 48, y: 420 };
    const area = spacing.area(region, [saved])!;
    const p = spacing.project(saved);
    expect(area.y).toBeGreaterThan(region.y);
    expect(p.y - area.y).toBeGreaterThanOrEqual(37);
    expect(area.height).toBeLessThan(200);
    expect(area.x).toBeLessThan(p.x);
    expect(area.x + area.width).toBeGreaterThan(p.x + card.width);
    expect(area.y + area.height).toBeGreaterThan(p.y + card.height);
    expect(spacing.area(region, [{ x: -500, y: 420 }])).toBeNull();
  });
});
