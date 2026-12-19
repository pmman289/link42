import { parseApiDate } from "./dateTime";
import type { LinkMonitorSample } from "./types";

export type SamplePoint = {
  x: number;
  time: number;
  latency: number | null;
  gap: boolean;
};

function niceCeiling(max: number) {
  if (max <= 0) return 1;
  const step = max / 4;
  const scale = 10 ** Math.floor(Math.log10(step));
  const multiplier = [1, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10].find((m) => m * scale >= step) ?? 10;
  return 4 * multiplier * scale;
}

/** 横轴按实际时间分布。历史记录时间无效或完全重合时按返回顺序展示。 */
export function monitorSeries(samples: LinkMonitorSample[], interval: number) {
  const times = samples.map((item) => parseApiDate(item.checked_at).getTime());
  const duration = times[times.length - 1] - times[0];
  const timed = duration > 0 && times.every((t, i) => !i || t >= times[i - 1]);
  let max = 0;
  const points: SamplePoint[] = samples.map((sample, i) => {
    const latency = sample.success ? sample.latency_ms : null;
    if (latency !== null) max = Math.max(max, latency);
    return {
      time: times[i], latency,
      x: timed ? (times[i] - times[0]) / duration : times.length === 1 ? .5 : i / (times.length - 1),
      gap: timed && i > 0 && times[i] - times[i - 1] > interval * 3000,
    };
  });
  return { points, ceiling: niceCeiling(max), timed, duration };
}

/** 在全部原始样本中定位光标，折线的显示精度不影响读数。 */
export function nearestSample(points: SamplePoint[], x: number): number {
  let low = 0;
  let high = points.length - 1;
  while (low < high) {
    const mid = Math.floor((low + high) / 2);
    if (points[mid].x < x) low = mid + 1;
    else high = mid;
  }
  if (low > 0 && x - points[low - 1].x < points[low].x - x) return low - 1;
  return high;
}

/** 每个像素列只画首尾和极值。丢包单独标红，丢包或采样中断处不连线。 */
export function monitorPaths(points: SamplePoint[], ceiling: number, width: number, height: number) {
  let stroke = "";
  let fill = "";
  let loss = "";
  let segment = "";
  let start = 0;
  let end = 0;
  function finish() {
    if (!segment) return;
    stroke += segment;
    fill += `${segment}L${end} ${height}H${start}Z`;
    segment = "";
  }
  for (let i = 0; i < points.length;) {
    const x = Math.round(points[i].x * width);
    const first = i;
    let min = i;
    let max = i;
    let missing = false;
    let gap = false;
    while (i < points.length && Math.round(points[i].x * width) === x) {
      const point = points[i];
      if (point.gap) gap = true;
      if (point.latency === null) missing = true;
      else {
        if (point.latency < (points[min].latency ?? Infinity)) min = i;
        if (point.latency > (points[max].latency ?? -Infinity)) max = i;
      }
      i++;
    }
    if (gap || missing) finish();
    if (missing) loss += `M${x} ${height - 6}v6`;
    const indices = [first, Math.min(min, max), Math.max(min, max), i - 1];
    for (const index of new Set(indices)) {
      const value = points[index].latency;
      if (value === null) continue;
      const y = Math.round(height * (1 - value / ceiling) * 10) / 10;
      if (!segment) start = x;
      segment += segment ? `L${x} ${y}` : `M${x} ${y}h0`;
      end = x;
    }
    if (missing) finish();
  }
  finish();
  return { stroke, fill, loss };
}
