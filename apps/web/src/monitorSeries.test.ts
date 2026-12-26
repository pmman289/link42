import { describe, expect, it } from "vitest";
import { monitorPaths, monitorSeries, nearestSample } from "./monitorSeries";
import type { LinkMonitorSample } from "./types";

function sample(seconds: number, latency: number | null): LinkMonitorSample {
  return {
    checked_at: new Date(Date.UTC(2026, 0, 1) + seconds * 1000).toISOString(),
    latency_ms: latency, success: latency !== null, error: null,
  };
}

describe("监测曲线", () => {
  it("按时间分布，在无响应的样本及过长的采样间隔处断线", () => {
    const { points, ceiling } = monitorSeries([sample(0, 4), sample(10, null), sample(20, 6), sample(100, 2)], 10);
    expect(points.map((p) => p.x)).toEqual([0, .1, .2, 1]);
    expect(points[3].gap).toBe(true);
    const paths = monitorPaths(points, ceiling, 200, 100);
    expect(paths.stroke.match(/M/g)).toHaveLength(3);
    expect(paths.fill.match(/Z/g)).toHaveLength(3);
    expect(paths.loss).toBe("M20 94v6");
    expect(nearestSample(points, .13)).toBe(1);
    expect(nearestSample(points, -.01)).toBe(0);
    expect(nearestSample(points, 2)).toBe(3);
  });

  it("单个样本、重复时间、无效时间和全丢包时仍可绘制", () => {
    const single = monitorSeries([sample(23, 0)], 10);
    expect(single.points[0].x).toBe(.5);
    expect(single.ceiling).toBeGreaterThan(0);
    const lost = sample(0, null);
    for (const checked_at of [lost.checked_at, "无效时间"]) {
      const { points, ceiling, timed } = monitorSeries([lost, { ...lost, checked_at }], 5);
      expect(timed).toBe(false);
      expect(points.map((p) => p.x)).toEqual([0, 1]);
      expect(monitorPaths(points, ceiling, 100, 60)).toEqual({ stroke: "", fill: "", loss: "M0 54v6M100 54v6", untimed: "" });
    }
    expect(nearestSample([], .5)).toBe(-1);
  });

  it("成功但未计时只断线，不标红或补零，同像素内的真实失败仍保留", () => {
    const untimed = { ...sample(10, null), success: true };
    const { points, ceiling } = monitorSeries([sample(0, 4), untimed, sample(20, 6)], 10);
    expect(points[1]).toMatchObject({ success: true, latency: null });
    const paths = monitorPaths(points, ceiling, 200, 100);
    expect(paths.loss).toBe("");
    expect(paths.untimed).toBe("M100 104v5");
    expect(paths.stroke.match(/M/g)).toHaveLength(2);
    expect(paths.stroke).not.toContain("M100 ");
    const mixed = monitorSeries([sample(0, 4), untimed, sample(10, null), sample(20, 6)], 10);
    expect(monitorPaths(mixed.points, mixed.ceiling, 200, 100)).toMatchObject({
      loss: "M100 94v6", untimed: "M100 104v5",
    });
  });

  it("两万条样本按显示宽度缩减绘制量，保留单次尖峰、丢包和逐条读数", () => {
    const samples = Array.from({ length: 20_000 }, (_, i) => sample(i, i === 10_000 ? 100 : i === 152 ? null : 5));
    const { points, ceiling } = monitorSeries(samples, 1);
    const paths = monitorPaths(points, ceiling, 400, 180);
    expect(paths.stroke).toContain("L200 0");
    expect(paths.loss).toContain("M3 ");
    expect(paths.stroke.length).toBeLessThan(24_000);
    expect(nearestSample(points, 152 / 19_999)).toBe(152);
    expect(nearestSample(points, 10_001 / 19_999)).toBe(10_001);
  });
});
