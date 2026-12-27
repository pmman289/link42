import { regionKey, regionOptionName } from "../regions";
import type { Position } from "../topologyLayout";
import { cost, gridGap, needsGrid, untangle, type Limit } from "./arrange";
import { places } from "./places";
import { regionAnchors } from "./regionLayout";

type Located = { region?: string | null };
type Zone = { name: string; ids: number[]; x: number; y: number };
type Grid = { cols: number; rows: number };
type Plan = Grid & ({ zone: Zone } | { axis: "x" | "y"; first: Plan; second: Plan });
export type GeoArea = Position & { width: number; height: number; name: string; count: number };

export function locateRegions(nodes: Located[]) {
  const zones = new Map<string, Zone>();
  const points = nodes.map(({ region }, id) => {
    const key = regionKey({ region: region ?? null });
    const anchor = regionAnchors.get(key);
    const name = anchor ? key : "";
    const zone = zones.get(name) ?? { name, ids: [], x: anchor?.[0] ?? 0, y: anchor?.[1] ?? 0 };
    zone.ids.push(id);
    zones.set(name, zone);
    return places.get(regionOptionName(region ?? ""));
  });
  const known = [...zones.values()].filter((z) => z.name);
  if (known.length < 2 && new Set(points.filter(Boolean).map(String)).size < 2) return null;
  return { known, unknown: zones.get(""), points };
}

function grids(zone: Zone) {
  const choices: Plan[] = [];
  for (let cols = 1; cols <= zone.ids.length; ++cols) {
    const rows = Math.ceil(zone.ids.length / cols);
    if (!choices.length || rows < choices[choices.length - 1].rows) choices.push({ zone, cols, rows });
  }
  return choices;
}

// 合并两块互不重叠的区域，只保留行数和列数不能同时缩减的排法。
function combine(left: Plan[], right: Plan[], axes: ("x" | "y")[]) {
  const byWidth = new Map<number, Plan>();
  for (const axis of axes) for (const first of left) for (const second of right) {
    const cols = axis === "x" ? first.cols + second.cols : Math.max(first.cols, second.cols);
    const rows = axis === "y" ? first.rows + second.rows : Math.max(first.rows, second.rows);
    if ((byWidth.get(cols)?.rows ?? Infinity) > rows) byWidth.set(cols, { axis, first, second, cols, rows });
  }
  let lowest = Infinity;
  return [...byWidth.values()].sort((a, b) => a.cols - b.cols).filter((plan) => {
    if (plan.rows >= lowest) return false;
    lowest = plan.rows;
    return true;
  });
}

// 在大区之间最大的地理间隔处分割。未知地域独立成块，靠近与其直连最多的大区。
function partition(zones: Zone[], portrait: boolean, unknown?: Zone, closest?: Zone): Plan[] {
  if (zones.length === 1) {
    const here = grids(zones[0]);
    return unknown && closest === zones[0] ? combine(grids(unknown), here, ["x", "y"]) : here;
  }
  // 跨洲先保留东西顺序，东亚等相邻区域则给南北方向留出更多空间。
  const span = Math.max(...zones.map((z) => z.x)) - Math.min(...zones.map((z) => z.x));
  const latitudeWeight = span >= 3.5 ? .8 : 1.45;
  let gap = -1;
  let cut = 0;
  let axis: "x" | "y" = "x";
  let sorted = zones;
  for (const dim of ["x", "y"] as const) {
    const order = [...zones].sort((a, b) => a[dim] - b[dim]);
    for (let i = 1; i < order.length; i++) {
      let weight = dim === "y" ? latitudeWeight : 1;
      // 竖屏中，经度范围重叠的南北区域可以共用整行宽度，避免空出一整列。
      if (portrait && dim === "y") {
        const north = order.slice(0, i).map((z) => z.x), south = order.slice(i).map((z) => z.x);
        if (Math.min(...north) <= Math.max(...south) && Math.min(...south) <= Math.max(...north)) weight = 2.2;
      }
      const distance = (order[i][dim] - order[i - 1][dim]) * weight;
      if (distance <= gap) continue;
      [gap, cut, axis, sorted] = [distance, i, dim, order];
    }
  }
  return combine(partition(sorted.slice(0, cut), portrait, unknown, closest),
    partition(sorted.slice(cut), portrait, unknown, closest), [axis]);
}

function place(plan: Plan, x: number, y: number, columns: number, rows: number,
  visit: (zone: Zone, grid: Grid, x: number, y: number, w: number, h: number) => void) {
  if ("zone" in plan) return visit(plan.zone, plan, x, y, columns, rows);
  const { axis, first, second } = plan;
  const w = axis === "x" ? Math.round(columns * first.cols / plan.cols) : columns;
  const h = axis === "y" ? Math.round(rows * first.rows / plan.rows) : rows;
  place(first, x, y, w, h, visit);
  if (axis === "x") place(second, x + w, y, columns - w, rows, visit);
  else place(second, x, y + h, columns, rows - h, visit);
}

// 同区的城市按经纬度分配位置。大区内的经纬跨度独立归一化，跨洲距离不会挤掉市内节点。
function localTargets(points: ([number, number] | undefined)[], ids: number[]) {
  const known = ids.flatMap((i) => points[i] ? [points[i]!] : []);
  const xs = known.map(([x]) => x), ys = known.map(([, y]) => y);
  const west = Math.min(...xs), north = Math.max(...ys);
  const dx = Math.max(...xs) - west, dy = north - Math.min(...ys);
  return ids.map((id) => {
    const point = points[id];
    if (!point || (!dx && !dy)) return null;
    return { x: dx ? (point[0] - west) / dx : .5, y: dy ? (north - point[1]) / dy : .5 };
  });
}

export function geographicPlan(
  locations: NonNullable<ReturnType<typeof locateRegions>>, neighbors: number[][],
  width: number, height: number, portrait: boolean,
) {
  const { known, unknown, points } = locations;
  const remote = new Set(unknown?.ids);
  const links = (z: Zone) => z.ids.reduce((sum, id) => sum + neighbors[id].filter((k) => remote.has(k)).length, 0);
  const closest = unknown && [...known].sort((a, b) => links(b) - links(a))[0];
  const lines: [number, number][] = [];
  neighbors.forEach((peers, id) => {
    for (const peer of peers) if (peer > id) lines.push([id, peer]);
  });
  const large = needsGrid(points.length, lines.length);
  const gap = large ? gridGap : portrait ? { x: 82, y: 76 } : { x: 108, y: 88 };
  const strideX = width + gap.x, strideY = height + gap.y;
  const aspect = portrait ? .61 : 2.12;
  const size = (p: Grid) => Math.max(p.cols * strideX, p.rows * strideY * aspect);
  const [plan] = partition(known, portrait, unknown, closest).sort((a, b) => size(a) - size(b));
  const positions: Position[] = [];
  const areas: GeoArea[] = [];
  const limits: Limit[] = [];
  place(plan, 0, 0, plan.cols, plan.rows, (zone, { cols, rows }, x, y, w, h) => {
    const { ids, name } = zone;
    areas.push({ name: name || "未定位", count: ids.length, x: x * strideX + 6, y: y * strideY + 6,
      width: w * strideX - 12, height: h * strideY - 12 });
    const targets = localTargets(points, ids);
    const slots = ids.map((_, k) => {
      const row = Math.floor(k / cols);
      const inRow = Math.min(cols, ids.length - row * cols);
      const u = large ? k % cols + .5 : (k % cols + .5) * w / inRow;
      const v = large ? row + .5 : (row + .5) * h / rows;
      return { u, v };
    });
    // 从边缘向中心安放已知位置。仅选了大区的节点占用余下的位置。
    const order = ids.map((id, k) => ({ id, target: targets[k] }));
    const distance = (t: Position | null) => t ? Math.hypot(t.x - .5, t.y - .5) : -1;
    order.sort((a, b) => distance(b.target) - distance(a.target));
    for (const { id, target } of order) {
      let best = 0;
      if (target) {
        const penalty = ({ u, v }: typeof slots[number]) =>
          (u - .5 - target.x * (w - 1)) ** 2 + (v - .5 - target.y * (h - 1)) ** 2;
        for (let k = 1; k < slots.length; k++) if (penalty(slots[k]) < penalty(slots[best])) best = k;
      }
      const [{ u, v }] = slots.splice(best, 1);
      const shiftX = target && !large ? (target.x - .5) * 48 : 0;
      const shiftY = target && !large ? (target.y - .5) * (portrait ? 8 : 24) : 0;
      positions[id] = { x: (x + u) * strideX - width / 2 + shiftX, y: (y + v) * strideY - height / 2 + 12 + shiftY };
      // 有城市方位时保持槽位。同一地点的多台机器可在区内留出走线通道。
      const p = positions[id];
      limits[id] = target ? { left: p.x, right: p.x, top: p.y, bottom: p.y } : {
        left: x * strideX + 20, right: (x + w) * strideX - width - 20,
        top: y * strideY + 46, bottom: (y + h) * strideY - height - 18,
      };
    }
  });

  // 大图保留规则通道。小图复用连线排布的局部退火，且每一步都受地域边界约束。
  let best = positions;
  if (lines.length && lines.length <= 50 && points.length <= 36) {
    for (let seed = 1; seed <= 3; ++seed) {
      const candidate = untangle(positions.slice(), lines, width, height, seed, 50, limits);
      if (cost(candidate, lines, width, height) < cost(best, lines, width, height)) best = candidate;
    }
  }
  // 单节点区域没有组内连线。保留纵向避让，横向居中，防止短横线被挤到相邻区域的边缘。
  for (const { ids } of unknown ? [...known, unknown] : known) {
    if (ids.length === 1) {
      const [i] = ids;
      best[i] = { x: positions[i].x, y: best[i].y };
    }
  }
  return { positions: best, areas };
}
