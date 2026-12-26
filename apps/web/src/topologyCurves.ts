import type { Position } from "./topologyLayout";

type Curve = { a: Position; b: Position; c: Position; d: Position; docked: boolean };

/** 从相邻的卡片边缘引出曲线。距离太小时退回中心直连，避免反折。 */
export function linkCurve(start: Position, end: Position, width: number, height: number, radial = false): Curve {
  const dx = end.x - start.x;
  const dy = end.y - start.y;
  const side = Math.abs(dx) > width + 40 && Math.abs(dx) > Math.abs(dy);
  if (radial || (!side && Math.abs(dy) < height + 32)) {
    const step = (t: number) => ({ x: start.x + dx * t, y: start.y + dy * t });
    return { a: start, b: step(1 / 3), c: step(2 / 3), d: end, docked: false };
  }
  const x = side ? Math.sign(dx) * width / 2 : 0;
  const y = side ? 0 : Math.sign(dy) * height / 2;
  const a = { x: start.x + x, y: start.y + y };
  const d = { x: end.x - x, y: end.y - y };
  // 在平直段拉开中部候选标签的间隔，交汇处优先给短边留出空间。
  const bend = dx === 0 || dy === 0 ? .27 : .4;
  const bendX = side ? (d.x - a.x) * bend : 0;
  const bendY = side ? 0 : (d.y - a.y) * bend;
  const b = { x: a.x + bendX, y: a.y + bendY };
  const c = { x: d.x - bendX, y: d.y - bendY };
  return { a, b, c, d, docked: true };
}

export function curvePath({ a, b, c, d }: Curve) {
  return `M${a.x} ${a.y}C${b.x} ${b.y} ${c.x} ${c.y} ${d.x} ${d.y}`;
}

// 标签、不可达标记和动画必须共用同一条路径，拖动过程中才能保持对齐。
export function curvePoint({ a, b, c, d }: Curve, t: number): Position {
  const u = 1 - t;
  const component = (key: "x" | "y") => u ** 3 * a[key] + 3 * u * u * t * b[key]
    + 3 * u * t * t * c[key] + t ** 3 * d[key];
  return { x: component("x"), y: component("y") };
}
