import type { Position } from "../topologyLayout";

type Line = [number, number];

// 密集图的行列间须容纳绕行通道和节点两侧的安全距离。
export const gridGap = { x: 94, y: 81 };

export function needsGrid(nodes: number, pairs: number) {
  return nodes > 72 || pairs > 180;
}

/** 线段与居中矩形的内部相交。切边允许通过，给绕行的控制点留出通道。 */
export function through(a: Position, b: Position, center: Position, rx: number, ry: number) {
  const dx = b.x - a.x;
  const dy = b.y - a.y;
  const x = center.x - a.x;
  const y = center.y - a.y;
  if (Math.abs(x - dx / 2) >= rx + Math.abs(dx / 2) ||
    Math.abs(y - dy / 2) >= ry + Math.abs(dy / 2)) return false;
  return Math.abs(dx * y - dy * x) < Math.abs(dx) * ry + Math.abs(dy) * rx;
}

function turn(a: Position, b: Position, c: Position) {
  return (b.x - a.x) * (c.y - a.y) - (b.y - a.y) * (c.x - a.x);
}

export function cost(points: Position[], lines: Line[], width: number, height: number, moved = -1) {
  let value = 0;
  for (let i = 0; i < lines.length; ++i) {
    const [u, v] = lines[i];
    const a = points[u], b = points[v];
    if (moved !== -1 && u !== moved && v !== moved) {
      if (through(a, b, points[moved], width / 2 + 10, height / 2 + 10)) value += 50;
      continue;
    }
    const length = Math.hypot((a.x - b.x) / width, (a.y - b.y) / height);
    value += length + Math.max(0, 1.8 - length) * 2;
    for (const c of points) {
      if (c !== a && c !== b && through(a, b, c, width / 2 + 10, height / 2 + 10)) value += 50;
    }
    for (let j = 0; j < (moved === -1 ? i : lines.length); j++) {
      const [s, t] = lines[j];
      const c = points[s], d = points[t];
      if (turn(a, b, c) * turn(a, b, d) < 0 && turn(c, d, a) * turn(c, d, b) < 0) value += 60;
    }
  }
  return value;
}

// 先连接核心和有多个已知邻居的节点，在尚有空位的扇区中安放末端分支。
function grow(neighbors: number[][], width: number, height: number, portrait: boolean, ids: number[], points: Position[]) {
  const lines: Line[] = [];
  const known = neighbors.map(() => [] as number[]);
  const available = new Set(neighbors.keys());
  ids.forEach((id, i) => {
    available.delete(id);
    for (const peer of known[id]) lines.push([peer, i]);
    for (const peer of neighbors[id]) known[peer].push(i);
  });
  const ratio = portrait ? .46 : 1.35;
  const rx = Math.sqrt(neighbors.length * ratio);
  const ry = Math.sqrt(neighbors.length / ratio);
  while (available.size) {
    const next = points.length;
    const rank = (k: number) => known[k].length * 10 + neighbors[k].length;
    let id = -1;
    for (const i of available) if (id < 0 || rank(i) > rank(id)) id = i;
    available.delete(id);
    ids.push(id);
    const peers = known[id];
    for (const peer of peers) lines.push([peer, next]);
    const center = peers.reduce((p, k) => ({
      x: p.x + points[k].x / peers.length, y: p.y + points[k].y / peers.length,
    }), { x: 0, y: 0 });
    let score = Infinity;
    let best = center;
    for (const radius of [0, 1.75, 2.4, 3.2, 4.4, 6, 8, 12]) {
      if (radius > 3 && score < 12) break;
      for (let step = 0; step < (radius === 0 ? 1 : 24); step++) {
        const angle = step * Math.PI / 12;
        const x = center.x + Math.cos(angle) * width * radius;
        const y = center.y + Math.sin(angle) * height * radius;
        if (points.some((p, j) => j !== next && Math.abs(p.x - x) < width + 35 && Math.abs(p.y - y) < height + 36)) continue;
        points[next] = { x, y };
        const value = cost(points, lines, width, height, next)
          + (x / width / rx) ** 2 + (y / height / ry) ** 2;
        if (value < score) { best = points[next]; score = value; }
      }
    }
    points[next] = best;
    for (const peer of neighbors[id]) known[peer].push(next);
  }
  const result: Position[] = [];
  ids.forEach((id, i) => { result[id] = points[i]; });
  return result;
}

/** 用各点最短跳数作为理想距离。矩阵仅在有上限的中小拓扑中创建。 */
function distances(neighbors: number[][]) {
  return neighbors.map((_, start) => {
    const hops = new Uint16Array(neighbors.length);
    const queue = [start];
    for (let i = 0; i < queue.length; i++) {
      const from = queue[i];
      for (const to of neighbors[from]) {
        if (hops[to] || to === start) continue;
        hops[to] = hops[from] + 1;
        queue.push(to);
      }
    }
    return hops;
  });
}

// 确定性起点，按跳数反复缩短长边、拉开距离太近的点。没有定时器或运行时物理引擎。
function relax(hops: Uint16Array[], seed: number) {
  const size = hops.length;
  const points = hops.map((_, i) => {
    const angle = i * (2.4 + seed * .731);
    return { x: Math.cos(angle) * (1 + i / size), y: Math.sin(angle) * (1 + i / size) };
  });
  const disconnected = Math.max(3, Math.sqrt(size));
  for (let step = 0; step < 36; step++) {
    for (let i = 0; i < size; i++) {
      const a = points[i];
      let x = 0, y = 0, weight = 0;
      for (let j = 0; j < size; j++) {
        if (i === j) continue;
        const dx = points[j].x - a.x;
        const dy = points[j].y - a.y;
        const target = hops[i][j] || disconnected;
        const pull = 1 / (target * target);
        const delta = pull * (1 - target / Math.max(.001, Math.sqrt(dx * dx + dy * dy)));
        x += dx * delta;
        y += dy * delta;
        weight += pull;
      }
      a.x += x / weight;
      a.y += y / weight;
    }
  }
  return points;
}

function spread(original: Position[], angle: number, width: number, height: number, portrait: boolean) {
  const cos = Math.cos(angle), sin = Math.sin(angle);
  const points = original.map(({ x, y }) => ({ x: x * cos - y * sin, y: y * cos + x * sin }));
  const xs = points.map((p) => p.x), ys = points.map((p) => p.y);
  const ratio = portrait ? .42 : 1.25;
  const scaleX = (Math.sqrt(points.length * ratio) - 1) * (width + 112) / Math.max(.01, Math.max(...xs) - Math.min(...xs));
  const scaleY = (Math.sqrt(points.length / ratio) - 1) * (height + 91) / Math.max(.01, Math.max(...ys) - Math.min(...ys));
  for (const p of points) {
    p.x *= scaleX;
    p.y *= scaleY;
  }
  // 以真实卡片宽高做碰撞分离。横向、纵向中选位移开销更小的一个。
  for (let pass = 0; pass < 24; pass++) {
    let changed = false;
    for (let i = 0; i < points.length; i++) {
      const a = points[i];
      for (let j = 0; j < i; j++) {
        const b = points[j];
        const x = width + 43 - Math.abs(a.x - b.x);
        const y = height + 33 - Math.abs(a.y - b.y);
        if (x <= 0 || y <= 0) continue;
        const axis = x / width < y / height ? "x" : "y";
        const shift = ((axis === "x" ? x : y) * .5 + .2) * (a[axis] < b[axis] ? -1 : 1);
        a[axis] += shift;
        b[axis] -= shift;
        changed = true;
      }
    }
    if (!changed) break;
  }
  return points;
}

export type Limit = { left: number; top: number; right: number; bottom: number };

function inside({ x, y }: Position, box: Limit) {
  return box.left <= x && box.right >= x && box.top <= y && box.bottom >= y;
}

// 局部退火只重新计分受移动点影响的线段。固定种子和步数，让不同刷新得到相同的布局。
export function untangle(points: Position[], lines: Line[], width: number, height: number,
  seed: number, temperature = 70, limits?: Limit[]) {
  const sample = () => (seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0) / 4294967296;
  const minX = Math.min(...points.map((p) => p.x)) - width * .6;
  const maxX = Math.max(...points.map((p) => p.x)) + width * .6;
  const minY = Math.min(...points.map((p) => p.y)) - height;
  const maxY = Math.max(...points.map((p) => p.y)) + height;
  let best = points.slice();
  let score = cost(points, lines, width, height);
  let minimum = score;
  const steps = Math.min(7500, points.length * 500);
  for (let i = 0; i < steps; ++i) {
    const index = Math.floor(sample() * points.length);
    const current = points[index];
    const heat = 1 - i / steps;
    const span = heat * 3 + .25;
    let x = current.x + (sample() - .5) * span * width * 2;
    let y = current.y + (sample() - .5) * span * height * 2.8;
    if (limits) {
      const { left, right, top, bottom } = limits[index];
      x = Math.max(left, Math.min(right, Math.round(x / 8) * 8));
      y = Math.max(top, Math.min(bottom, Math.round(y / 8) * 8));
    } else if (x < minX || x > maxX || y < minY || y > maxY) continue;
    const other = points.findIndex((p, k) => k !== index &&
      Math.abs(p.x - x) < width + (limits ? 68 : 29) && Math.abs(p.y - y) < height + (limits ? 56 : 29));
    if (other !== -1 && (sample() > .15 || (limits &&
      (!inside(current, limits[other]) || !inside(points[other], limits[index]))))) continue;
    const moved = other === -1 ? index : -1;
    const before = cost(points, lines, width, height, moved);
    points[index] = other === -1 ? { x, y } : points[other];
    if (other !== -1) points[other] = current;
    const delta = cost(points, lines, width, height, moved) - before;
    if (delta > 0 && sample() > Math.exp(-delta / (heat ** 3 * temperature))) {
      if (other !== -1) points[other] = points[index];
      points[index] = current;
      continue;
    }
    score += delta;
    if (score < minimum) {
      minimum = score;
      best = points.slice();
    }
  }
  return best;
}

/** 输入已按度数和 ID 排序。大图采用邻接遍历分配连续槽位，限制首屏排布时间。 */
export function arrange(neighbors: number[][], width: number, height: number, portrait: boolean) {
  const size = neighbors.length;
  const lines: Line[] = [];
  neighbors.forEach((peers, i) => {
    for (const j of peers) if (j > i) lines.push([i, j]);
  });
  if (needsGrid(size, lines.length)) {
    const columns = Math.ceil(Math.sqrt(size * (portrait ? .5 : 1.2)));
    const seen = new Set<number>();
    const queue: number[] = [];
    const add = (id: number) => { if (!seen.has(id)) { seen.add(id); queue.push(id); } };
    for (let i = 0; i < size; ++i) {
      if (seen.has(i)) continue;
      const start = queue.length;
      add(i);
      for (let j = start; j < queue.length; j++) neighbors[queue[j]].forEach(add);
    }
    const grid: Position[] = [];
    queue.forEach((id, i) => {
      const row = Math.floor(i / columns);
      const column = row % 2 ? columns - 1 - i % columns : i % columns;
      grid[id] = { x: column * (width + gridGap.x), y: row * (height + gridGap.y) };
    });
    return grid;
  }
  // 先剥离树枝，只对可能形成环的部分做全局排布。
  const degree = neighbors.map((peers) => peers.length);
  const leaves = neighbors.flatMap((_, i) => degree[i] < 2 ? [i] : []);
  for (const id of leaves) {
    for (const peer of neighbors[id]) if (--degree[peer] === 1) leaves.push(peer);
  }
  const core = degree.flatMap((d, i) => d > 1 ? [i] : []);
  const graph = core.map((id) => neighbors[id].map((k) => core.indexOf(k)).filter((k) => k !== -1));
  const skeleton = graph.flatMap((peers, i) => peers.filter((j) => i < j).map((j): Line => [i, j]));
  const hops = distances(graph);
  if (!core.length) return grow(neighbors, width, height, portrait, [], []);
  let best: Position[] = [];
  let score = Infinity;
  const trials = size <= 28 ? 4 : 2;
  for (let seed = 0; seed < trials; seed++) {
    const original = relax(hops, seed);
    let candidate: Position[] = [];
    let rank = Infinity;
    for (let step = 0; step < 8; step++) {
      const points = spread(original, Math.PI * step / 8, width, height, portrait);
      const value = cost(points, skeleton, width, height);
      if (value < rank) {
        rank = value;
        candidate = points;
      }
    }
    if (core.length <= 32 && skeleton.length <= 48 && rank > skeleton.length * 3) {
      candidate = untangle(candidate, skeleton, width, height, seed + 1);
    }
    for (const scale of (core.length < size ? [1, 1.25, 1.55, 1.9] : [1])) {
      const expanded = candidate.map((p) => ({
        x: (p.x - candidate[0].x) * scale, y: (p.y - candidate[0].y) * scale,
      }));
      const full = grow(neighbors, width, height, portrait, core.slice(), expanded);
      const value = cost(full, lines, width, height);
      if (value < score) {
        score = value;
        best = full;
      }
    }
  }
  if (size <= 36 && lines.length <= 50) best = untangle(best, lines, width, height, 1, 2);
  // 第一个核心节点保持固定原点，屏幕方向改变时仍能找到它。
  return best.map(({ x, y }) => ({ x: Math.round(x - best[0].x), y: Math.round(y - best[0].y) }));
}
