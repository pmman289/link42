import type { TopologyEdge, TopologyNode } from "./types";
import { arrange } from "./topology/arrange";
import { geographicPlan, locateRegions } from "./topology/geography";

export type Position = { x: number; y: number };
type Point = [number, number];

export const NODE_WIDTH = 184;
export const NODE_HEIGHT = 68;
export const COMPACT_WIDTH = 140;
export const COMPACT_HEIGHT = 50;

type Node = Pick<TopologyNode, "id" | "topology_x" | "topology_y"> & { region?: string | null };
type Edge = Pick<TopologyEdge, "local_node_id" | "peer_node_id">;

// 多条链路汇聚在一个节点时，让外围节点沿四边排布，避免中心被推到角落、同排连线重叠。
function hubPositions(count: number, portrait: boolean): Point[] {
  const leaves = count - 1;
  const horizontal = portrait ? 2 : Math.round(leaves * .55);
  const vertical = leaves - horizontal;
  const columns = Math.ceil(horizontal / 2);
  const rows = Math.ceil(vertical / 2);
  const halfWidth = portrait ? 193 : Math.max(340, columns * 117);
  const halfHeight = (rows + 1) * (portrait ? 33 : 55);
  const points: Point[] = [[0, 0]];
  for (const sign of [-1, 1]) {
    const across = sign < 0 ? columns : horizontal - columns;
    const down = sign < 0 ? rows : vertical - rows;
    for (let i = 0; i < across; i++) points.push([halfWidth * ((2 * i + 1) / across - 1), sign * halfHeight]);
    for (let i = 0; i < down; i++) points.push([sign * halfWidth, halfHeight * (2 * (i + 1) / (down + 1) - 1)]);
  }
  return points;
}

function automaticPositions(count: number, hub: boolean, portrait: boolean): Point[] {
  if (count < 2) return [[0, 0]];
  if (hub && count >= 8) return hubPositions(count, portrait);
  if (portrait) {
    if (count === 2) return [[0, -100], [0, 100]];
    if (count === 3) return [[0, -100], [-101, 80], [101, 80]];
    if (hub && count <= 7) {
      // 两列叶子留出中间通道。顶端和底端的链路从两侧卡片之间穿过。
      const pair = (y: number): Point[] => [[-122, y], [122, y]];
      if (count === 4) return [[0, 0], [0, -120], ...pair(120)];
      const spacing = count === 5 ? 143 : 100;
      const leaves: Point[] = [...pair(-spacing), ...pair(spacing)];
      if (count >= 6) leaves.push([0, -190]);
      if (count === 7) leaves.push([0, 190]);
      return [[0, 0], ...leaves];
    }
    if (!hub && count <= 12) {
      const rows = Math.ceil(count / 2);
      return Array.from({ length: count }, (_, i): Point => [
        i < rows ? -137 : 137, (i < rows ? i : count - 1 - i) * 115,
      ]);
    }
  } else {
    if (count === 2) return [[-247, 0], [247, 0]];
    if (count === 3) return [[0, -90], [-305, 90], [305, 90]];
    if (hub && count <= 7) {
      const columns = [Math.ceil((count - 1) / 2), Math.floor((count - 1) / 2)];
      return [[0, 0], ...columns.flatMap((length, side) => Array.from({ length }, (_, i): Point => [
        (side ? 1 : -1) * 362, (i - (length - 1) / 2) * (length === 2 ? 182 : 108),
      ]))];
    }
  }
  if (count <= 12) {
    const ring = count - Number(hub);
    const positions: Point[] = hub ? [[0, 0]] : [];
    // 在较宽的工作区尽量使用横向空间，两点间保留指标标签的宽度。
    const rx = portrait ? ring * 37 : Math.max(346, ring * 45);
    const ry = portrait ? Math.max(195, ring * 47) : Math.max(145, ring * 24);
    for (let i = 0; i < ring; i++) {
      const angle = 2 * Math.PI * i / ring - Math.PI / 2 + (ring % 2 ? 0 : Math.PI / ring);
      positions.push([Math.cos(angle) * rx, Math.sin(angle) * ry]);
    }
    return positions;
  }
  // 多节点用等距行列保证卡片可分辨，避免环形布局两端拥挤。
  const columns = Math.ceil(Math.sqrt(count) * (portrait ? .7 : 1.1));
  return Array.from({ length: count }, (_, i): Point => [(i % columns) * 322, Math.floor(i / columns) * 156]);
}

export function layoutTopology(nodes: Node[], edges: Edge[], portrait = false): Record<number, Position> {
  return planTopology(nodes, edges, portrait).positions;
}

/** 优先拟合地域，缺少方位时按无向邻接关系排布。平行线路和监测刷新不改变位置。 */
export function planTopology(nodes: Node[], edges: Edge[], portrait = false, geographic = true) {
  const adjacent = new Map(nodes.map(({ id }) => [id, new Set<number>()]));
  for (const edge of edges) {
    const { local_node_id: from, peer_node_id: to } = edge;
    if (!adjacent.has(from) || !adjacent.has(to) || from === to) continue;
    adjacent.get(from)!.add(to);
    adjacent.get(to)!.add(from);
  }
  const degree = (node: Node) => adjacent.get(node.id)!.size;
  const ordered = [...nodes].sort((a, b) => degree(b) - degree(a) || a.id - b.id);
  const hub = Boolean(ordered.length && degree(ordered[0]) >= Math.max(3, (ordered.length - 1) / 2));
  const result: Record<number, Position> = {};
  const reserved: Position[] = [];
  const compact = portrait && nodes.length > 2;
  const width = compact ? COMPACT_WIDTH : NODE_WIDTH;
  const height = compact ? COMPACT_HEIGHT : NODE_HEIGHT;
  const pairCount = ordered.reduce((count, node) => count + degree(node), 0) / 2;
  const mixed = nodes.length >= 5 && pairCount > 1 && (!hub || pairCount > degree(ordered[0]) + 1);
  const index = new Map(ordered.map(({ id }, i) => [id, i]));
  const neighbors = ordered.map(({ id }) =>
    Array.from(adjacent.get(id)!, (peer) => index.get(peer)!).sort((a, b) => a - b));
  const locations = locateRegions(ordered);
  const geo = geographic && locations ? geographicPlan(locations, neighbors, width, height, portrait) : null;
  const base = geo?.positions ?? (mixed ? arrange(neighbors, width, height, portrait)
    : automaticPositions(nodes.length, hub, portrait).map(([x, y]) => ({ x, y })));
  const slots = base.map(({ x, y }) => ({ x: 420 + x, y: 260 + y }));
  const occupied = (slot: Position) => reserved.some((pin) =>
    Math.abs(pin.x - slot.x) < width + 8 && Math.abs(pin.y - slot.y) < height + 8);

  // 先保留手动坐标。重排或切换横竖屏时，只有与手动位置相撞的自动卡片需要换位置。
  const spare: Position[] = [];
  for (const [i, node] of ordered.entries()) {
    if (node.topology_x == null && node.topology_y == null) continue;
    const { x, y } = slots[i];
    const pin = { x: node.topology_x ?? x, y: node.topology_y ?? y };
    result[node.id] = pin;
    reserved.push(pin);
    spare.push(slots[i]);
  }
  const available = spare.filter((slot) => !occupied(slot));
  const bottom = slots.reduce((y, p) => Math.max(y, p.y), 0);
  for (const [i, node] of ordered.entries()) {
    if (result[node.id]) continue;
    const slot = slots[i];
    if (!occupied(slot)) result[node.id] = slot;
    else if (available.length) result[node.id] = available.pop()!;
    else {
      // 一个手动位置可能压住多个预设位置。只在所有空位耗尽时向下扩展画布。
      const extra = { x: slot.x, y: bottom };
      do { extra.y += height + 48; } while (occupied(extra));
      reserved.push(extra);
      result[node.id] = extra;
    }
  }
  // 拖动越界时只撤去成员或标题会被误标的分区，其他区域和固定点仍保留。
  const areas = (geo?.areas ?? []).map((area) => ({ ...area, x: area.x + 420, y: area.y + 260 }))
    .filter((area) => !reserved.length || ordered.every(({ id }, i) => {
      const { x, y } = result[id];
      const right = area.x + area.width, bottom = area.y + area.height;
      const member = slots[i].x >= area.x && slots[i].x < right && slots[i].y >= area.y && slots[i].y < bottom;
      if (member) return x >= area.x && x + width <= right && y >= area.y + 37 && y + height <= bottom;
      return x + width <= area.x || x >= right || y + height <= area.y || y >= bottom;
    }));
  return { positions: result, areas, slots, canFit: !!locations };
}
