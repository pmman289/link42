import { curvePath, curvePoint, linkCurve } from "../topologyCurves";
import { COMPACT_WIDTH, type Position } from "../topologyLayout";
import { needsGrid, through } from "./arrange";

export type Route = {
  path: string;
  length: number;
  docked: boolean;
  samples: Position[];
  point: (ratio: number) => Position;
};

type Card = Position & { id: number };
const distance = (a: Position, b: Position) => Math.hypot(b.x - a.x, b.y - a.y);
const coords = (p: Position) => `${p.x} ${p.y}`;
function mix(a: Position, b: Position, t: number) {
  return { x: a.x + t * (b.x - a.x), y: a.y + t * (b.y - a.y) };
}

// 大图的行列间有固定空隙。先试单条通道，沿途有障碍再组合起点和终点旁的两条通道。
// 同一行上的多条长线交替从两侧绕开，锁定后把相邻线分到不同位置。
function corridor(a: Position, b: Position, cards: Card[], rx: number, ry: number, seed: number) {
  const clear = (path: Position[]) => path.every((p, i) =>
    i === 0 || !cards.some((card) => through(path[i - 1], p, card, rx, ry)));
  const gapX = rx + 10 + Math.floor(seed / 2) % 5 * 14;
  const gapY = ry + 9 + Math.floor(seed / 2) % 5 * 12;
  const side = seed % 2 ? 1 : -1;
  const sx = Math.sign(b.x - a.x) || side;
  const sy = Math.sign(b.y - a.y) || side;
  const fromX = a.x + sx * gapX, fromY = a.y + sy * gapY;
  const toX = b.x - sx * gapX, toY = b.y - sy * gapY;
  const xFirst = [a, { x: fromX, y: a.y }, { x: fromX, y: toY }, { x: b.x, y: toY }, b];
  const yFirst = [a, { x: a.x, y: fromY }, { x: toX, y: fromY }, { x: toX, y: b.y }, b];
  const options: Position[][] = [];
  if (a.x === b.x || Math.abs(a.x - b.x) > gapX + rx) {
    for (const x of [fromX, toX]) options.push([a, { x, y: a.y }, { x, y: b.y }, b]);
  }
  if (a.y === b.y || Math.abs(a.y - b.y) > gapY + ry) {
    for (const y of [fromY, toY]) options.push([a, { x: a.x, y }, { x: b.x, y }, b]);
  }
  if (Math.abs(a.x - b.x) > gapX && Math.abs(a.y - b.y) > gapY) {
    options.push(...(side > 0 ? [xFirst, yFirst] : [yFirst, xFirst]));
  }
  return options.find(clear);
}

/** 优先直连。遇到挡路的节点才搜索矩形拐点，用总长和转弯数选择绕行路线。 */
function detour(a: Position, b: Position, cards: Card[], rx: number, ry: number, seed: number, large: boolean) {
  if (!cards.some((card) => through(a, b, card, rx, ry))) return [a, b];
  if (large) {
    const path = corridor(a, b, cards, rx, ry, seed);
    if (path) return path;
  }
  const todo = [{ via: [a, b], score: distance(a, b) }];
  const visited = new Set<string>();
  // 大批手动点重叠时避免路径搜索阻塞拖动。无法绕开时保留真实端点。
  const limit = large ? 8 : 120;
  for (let attempt = 0; attempt < limit && todo.length; attempt++) {
    const { via, score } = todo.shift()!;
    let clear = true;
    for (let i = 1; i < via.length; i++) {
      const from = via[i - 1], to = via[i];
      const block = cards.find((card) => through(from, to, card, rx, ry));
      if (!block) continue;
      clear = false;
      for (const dx of [-rx - 3, rx + 3]) {
        for (const dy of [-ry - 3, ry + 3]) {
          const corner = { x: block.x + dx, y: block.y + dy };
          if (via.some((p) => distance(p, corner) < 1)) continue;
          const candidate = [...via.slice(0, i), corner, ...via.slice(i)];
          const key = candidate.map(coords).join(",");
          if (visited.has(key)) continue;
          visited.add(key);
          const extra = distance(from, corner) + distance(corner, to) - distance(from, to);
          todo.push({ via: candidate, score: score + extra + 12 });
        }
      }
      todo.sort((x, y) => x.score - y.score);
      break;
    }
    if (clear) return via;
  }
  return (!large && corridor(a, b, cards, rx, ry, seed)) || [a, b];
}

// 以圆角替换折点。标签和断开标记按同一路径上的长度选点。
function rounded(via: Position[]): Route {
  let path = "M" + coords(via[0]);
  const samples = [via[0]];
  for (let i = 1; i < via.length - 1; i++) {
    const p = via[i];
    const a = mix(p, via[i - 1], Math.min(.35, 14 / distance(p, via[i - 1])));
    const b = mix(p, via[i + 1], Math.min(.35, 14 / distance(p, via[i + 1])));
    path += ` L${coords(a)} Q${coords(p)} ${coords(b)}`;
    for (let j = 0; j <= 4; j++) {
      const t = j / 4;
      samples.push(mix(mix(a, p, t), mix(p, b, t), t));
    }
  }
  const last = via[via.length - 1];
  path += " L" + coords(last);
  samples.push(last);
  const lengths = [0];
  for (let i = 1; i < samples.length; i++) lengths.push(lengths[i - 1] + distance(samples[i - 1], samples[i]));
  const length = lengths[lengths.length - 1];
  function point(ratio: number) {
    const at = length * ratio;
    for (let i = 1; i < samples.length; i++) {
      if (at <= lengths[i]) {
        return mix(samples[i - 1], samples[i], (at - lengths[i - 1]) / (lengths[i] - lengths[i - 1] || 1));
      }
    }
    return last;
  }
  return { path, length, point, samples, docked: false };
}

// 地域分区容易让多条长线沿同一列卡片绕行。若主要路段重合，尝试从另一侧的空隙通过。
function separateRoutes(
  via: Position[], cards: Card[], rx: number, ry: number, previous: Route[],
) {
  const first = via[0], last = via[via.length - 1];
  const occupied = (p: Position) => previous.some(({ samples }) =>
    samples.some((b, i) => i > 0 && through(samples[i - 1], b, p, 11, 11)));
  function shared(path: Position[]) {
    let overlap = 0;
    for (let i = 1; i < path.length; ++i) {
      const a = path[i - 1], b = path[i], length = distance(a, b);
      if (length < 46) continue;
      for (const t of [.2, .4, .6, .8]) if (occupied(mix(a, b, t))) overlap += length / 4;
    }
    return overlap;
  }
  if (shared(via) < 108) return via;
  const vertical = Math.abs(first.y - last.y) > Math.abs(first.x - last.x);
  const span = vertical ? Math.abs(last.y - first.y) : Math.abs(last.x - first.x);
  if (span < 150) return via;
  const axis = vertical ? "x" : "y";
  const gap = vertical ? rx : ry;
  const lo = Math.min(first[axis], last[axis]), hi = Math.max(first[axis], last[axis]);
  const low = Math.min(lo, ...cards.map((c) => c[axis])) - gap - 18;
  const high = Math.max(hi, ...cards.map((c) => c[axis])) + gap + 18;
  for (const extra of [18, 40, 62]) for (const value of [lo - gap - extra, hi + gap + extra]) {
    if (value < low || value > high) continue;
    const path = [first, { ...first, [axis]: value }, { ...last, [axis]: value }, last];
    if (path.some((p, i) => i > 0 && cards.some((c) => through(path[i - 1], p, c, rx, ry)))) continue;
    if (shared(path) < 70) return path;
  }
  return via;
}

type Routing = {
  width: number; height: number; radial: boolean; offset?: number;
  pairCount?: number; lane?: number; previous?: Route[];
};

export function routeLink(from: Card, to: Card, nodes: Card[], options: Routing): Route {
  const { width, height, radial, offset = 0, pairCount = 0 } = options;
  const len = distance(from, to) || 1;
  const dx = (to.y - from.y) * offset / len, dy = (from.x - to.x) * offset / len;
  const a = { x: from.x + dx, y: from.y + dy };
  const b = { x: to.x + dx, y: to.y + dy };
  const cards = nodes.filter((p) => p.id !== from.id && p.id !== to.id);
  // 分区排布时给绕过同排节点的长线留出读数通道。大图仍使用约定的网格通道。
  const large = needsGrid(nodes.length, pairCount);
  const margin = options.previous && radial && width > COMPACT_WIDTH && !large ? 21 : 9;
  const rx = width / 2 + margin, ry = height / 2 + margin;
  if (!radial && !offset) {
    const curve = linkCurve(a, b, width, height);
    const point = (t: number) => curvePoint(curve, t);
    const samples = Array.from({ length: 13 }, (_, i) => point(i / 12));
    const blocked = cards.some((card) => samples.some((p, i) =>
      i > 0 && through(samples[i - 1], p, card, rx, ry)));
    if (!blocked && curve.docked) {
      return { path: curvePath(curve), point, samples, length: distance(curve.a, curve.d), docked: true };
    }
  }
  const lane = options.lane ?? (31 * from.id + 13 * to.id) % 17;
  let path = detour(a, b, cards, rx, ry, lane, large);
  // 手动固定的节点可能只留下窄缝。保留原来的绕行余量再试一次。
  if (margin > 9 && path.length === 2 && cards.some((c) => through(a, b, c, width / 2, height / 2))) {
    path = detour(a, b, cards, width / 2 + 9, height / 2 + 9, lane, large);
  }
  const via = path.length > 2 && options.previous?.length
    ? separateRoutes(path, cards, rx, ry, options.previous) : path;
  // 裁到卡片边界，淡化背景节点时也不能让连线透过卡片文字。
  function dock(p: Position, next: Position, center: Position) {
    const dx = next.x - p.x, dy = next.y - p.y;
    const tx = dx ? (center.x + Math.sign(dx) * width / 2 - p.x) / dx : Infinity;
    const ty = dy ? (center.y + Math.sign(dy) * height / 2 - p.y) / dy : Infinity;
    return mix(p, next, Math.min(via.length === 2 ? .49 : 1, tx, ty));
  }
  const first = dock(a, via[1], from);
  const last = dock(b, via[via.length - 2], to);
  via[0] = first;
  via[via.length - 1] = last;
  return rounded(via);
}
