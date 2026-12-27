import type { Position } from "../topologyLayout";
import { cost as drawingCost } from "./arrange";
import type { Grouped } from "./groups";

// 示意图的东西、南北相对顺序，向右为东、向下为南。没有为自定义地域推测坐标。
export const regionAnchors = new Map<string, [number, number]>([
  ["北美", [0, 2]], ["南美", [1, 8]], ["欧洲", [3, 0]], ["非洲", [3, 7]],
  ["中东", [4, 4]], ["南亚", [5, 5]], ["东南亚", [6, 6]], ["新加坡", [6, 7]],
  ["内地", [7, 3]], ["香港", [7.2, 5]], ["澳门", [7, 5]], ["台湾", [8, 4.5]],
  ["韩国", [8.5, 2]], ["日本", [10, 2.5]], ["大洋洲", [10, 9]],
]);

type Arrangement = { positions: Position[]; w: number; h: number };

/** 最多六组，尝试有限个卡片排列。先避免穿卡和交叉，再尽可能保留方位。 */
export function fitRegionGroups(
  data: Grouped, width: number, slots: Position[], w: number, h: number,
): Arrangement | null {
  const { groups, crossings } = data;
  if (!width || data.by !== "region" || groups.length < 2 || groups.length > 6) return null;
  const locations = groups.map((group) => regionAnchors.get(group.name));
  const known = locations.filter((item) => item !== undefined);
  if (known.length < 2) return null;
  const lines = crossings.map(({ from, to }): [number, number] => [groups.indexOf(from), groups.indexOf(to)]);
  const candidates = [{ positions: slots, w, h }];
  if (slots.length === 3 || slots.length === 5) {
    candidates.push({ positions: slots.map(({ x, y }) => ({ x, y: h - y })), w, h });
  }
  if (slots.length === 4 && width >= 850) {
    // 允许一组位于三角形内部，给三向汇聚和远程连接各留一条通道。
    candidates.push({ positions: [
      { x: width * .135, y: 60 }, { x: width * .865, y: 60 },
      { x: width / 2, y: 176 }, { x: width / 2, y: 292 },
    ], w: Math.min(180, width * .16), h: 352 });
  }
  const minX = Math.min(...known.map(([x]) => x)), maxX = Math.max(...known.map(([x]) => x));
  const minY = Math.min(...known.map(([, y]) => y)), maxY = Math.max(...known.map(([, y]) => y));
  const targets = locations.map((point) => point && {
    x: maxX === minX ? .5 : (point[0] - minX) / (maxX - minX),
    y: maxY === minY ? .5 : (point[1] - minY) / (maxY - minY),
  });
  let best: Arrangement | null = null;
  let lowest = Infinity;
  for (const candidate of candidates) {
    const points: Position[] = [];
    function assign(used: number, penalty: number) {
      if (penalty >= lowest) return;
      if (points.length === slots.length) {
        const score = penalty + drawingCost(points, lines, candidate.w, 82);
        if (score < lowest) {
          lowest = score;
          best = { ...candidate, positions: points.slice() };
        }
        return;
      }
      const target = targets[points.length];
      candidate.positions.forEach((slot, index) => {
        if (used & (1 << index)) return;
        const dx = target ? slot.x / width - target.x : 0;
        const dy = target ? slot.y / candidate.h - target.y : 0;
        points.push(slot);
        assign(used | (1 << index), penalty + 16 * (dx * dx + dy * dy));
        points.pop();
      });
    }
    assign(0, 0);
  }
  return best;
}
