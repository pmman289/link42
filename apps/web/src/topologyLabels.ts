import { COMPACT_HEIGHT, COMPACT_WIDTH, NODE_HEIGHT, NODE_WIDTH, type Position } from "./topologyLayout";
import { curvePoint, linkCurve } from "./topologyCurves";
import { through } from "./topology/arrange";
import type { GeoArea } from "./topology/geography";
import type { Route } from "./topology/routes";

type Box = Position & { width: number; height: number };
type Link = {
  id: string; local_node_id: number; peer_node_id: number; link_count: number; caption: string;
  route?: Route; priority?: number; brief?: string; stacked?: string;
};
type Label = { ratio: number; text: string; offset?: Position };

const ratios = [.5, .4, .6, .3, .7, .2, .8];
const outerRatios = [.67, .6, .75, .5, .4, .33, .25, .2, .8];

function overlaps(a: Box, b: Box, padding: number) {
  return Math.abs(a.x - b.x) * 2 < a.width + b.width + 2 * padding
    && Math.abs(a.y - b.y) * 2 < a.height + b.height + 2 * padding;
}

// 横向分带索引。复用绘制路径的采样点，未显示指标的线也不能被别人的标签盖住。
function routeObstacles(links: Link[], labelHeight: number, padding: number) {
  type Segment = { id: string; a: Position; b: Position };
  const bands = new Map<number, Segment[]>();
  const band = (y: number) => Math.floor(y / 96);
  const margin = labelHeight / 2 + padding;
  const long: Segment[] = [];
  for (const { id, route } of links) {
    if (!route) continue;
    const { samples } = route;
    for (let i = 1; i < samples.length; ++i) {
      const segment = { id, a: samples[i - 1], b: samples[i] };
      const low = band(Math.min(segment.a.y, segment.b.y) - margin);
      const high = band(Math.max(segment.a.y, segment.b.y) + margin);
      if (high - low > 64) {
        long.push(segment);
        continue;
      }
      for (let k = low; k <= high; ++k) {
        const items = bands.get(k) ?? [];
        items.push(segment);
        bands.set(k, items);
      }
    }
  }
  return (box: Box, current: string, gap: number) => {
    const hit = ({ id, a, b }: Segment) => id !== current && through(a, b, box, box.width / 2 + gap, box.height / 2 + gap);
    return bands.get(band(box.y))?.some(hit) || long.some(hit);
  };
}

export function labelScale(zoom: number) {
  return 1 / Math.min(1, Math.max(.6, zoom));
}

// 标题跟随大区缩放，预留实际文字空间。优先靠左，避开跨区长线。
export function areaHeadings(areas: GeoArea[], links: { route: Route }[], zoom: number) {
  const scale = labelScale(zoom);
  return areas.map((area) => {
    const width = (area.name.length * 13 + 10 + String(area.count).length * 8) * scale;
    const height = 18 * scale;
    const space = area.width - width - 30;
    const choices = [7, -8].flatMap((top) => [0, 1, .33, .67, .5].map((t) => ({
      x: area.x + 15 + space * t + width / 2, y: area.y + top + height / 2,
      top, left: 15 + space * t, width, height,
    })));
    const clear = (box: Box) => !links.some(({ route }) => route.samples.some((p, i) =>
      i > 0 && through(route.samples[i - 1], p, box, width / 2 + 3, height / 2 + 2)));
    return choices.find(clear) ?? choices[0];
  });
}

/** 以节点中心为坐标原点标记各条线的可用位置。先安排告警和并行线，同级优先短边。 */
export function layoutLabels(
  nodes: { id: string; position: Position }[], links: Link[], compact: boolean, radial = false, zoom = 1,
  reserved: Box[] = [],
) {
  const width = compact ? COMPACT_WIDTH : NODE_WIDTH;
  const height = compact ? COMPACT_HEIGHT : NODE_HEIGHT;
  const byId = new Map(nodes.map(({ id, position }) => [Number(id), position]));
  const taken: Box[] = nodes.map(({ position }) => ({ ...position, width, height }));
  taken.push(...reserved);
  const labels = new Map<string, Label>();
  const scale = labelScale(zoom);
  const small = zoom < .8;
  const rowHeight = (small ? 19 : 24) * scale;
  const extraRow = (small ? 14 : 15) * scale;
  const detailed = links.length <= 72;
  const room = radial && detailed ? (compact ? 8 : 16) * scale : 3;
  const gaps = room > 3 ? [room, room * .55, 3] : [3];
  const blocked = routeObstacles(links, rowHeight + extraRow, room);
  const lines = links.flatMap((link) => {
    if (!link.caption) return [];
    if (link.route) return [{ link, length: link.route.length, point: link.route.point }];
    const start = byId.get(link.local_node_id);
    const end = byId.get(link.peer_node_id);
    if (!start || !end) return [];
    const dx = end.x - start.x;
    const dy = end.y - start.y;
    const curve = linkCurve(start, end, width, height, radial);
    return [{ link, point: (t: number) => curvePoint(curve, t), length: Math.hypot(dx, dy) }];
  });
  lines.sort((a, b) => (b.link.priority ?? 0) - (a.link.priority ?? 0)
    || a.length - b.length || a.link.id.localeCompare(b.link.id));
  const usual = radial && !reserved.length ? outerRatios : ratios;
  const extended = usual.concat([.45, .55, .35, .65, .15, .85, .1, .9, .05, .95]);
  // 适应画布已包含地域标题。上方绕行的长线可借用标题之间的空位。
  const left = Math.min(...taken.map((b) => b.x - b.width / 2)) - 16;
  const right = Math.max(...taken.map((b) => b.x + b.width / 2)) + 16;
  const top = Math.min(...nodes.map(({ position }) => position.y - height / 2 - 14),
    ...reserved.map((b) => b.y - b.height / 2));
  const bottom = Math.max(...taken.map((b) => b.y + b.height / 2)) + 14;
  const clear = (box: Box, id: string, gap = 3) =>
    box.x - box.width / 2 >= left && box.x + box.width / 2 <= right &&
    box.y - box.height / 2 >= top && box.y + box.height / 2 <= bottom &&
    !taken.some((other) => overlaps(box, other, gap)) && !blocked(box, id, gap * 2 / 3);
  for (const { link, point } of lines) {
    const captions = [link.caption];
    if (link.stacked) captions.push(link.stacked);
    if (link.brief && link.brief !== link.caption) captions.push(link.brief);
    else if (!link.route && link.link_count > 1) captions.push(`${link.link_count} 条链路`);
    const candidates = link.route && detailed ? extended : usual;
    for (const text of captions) {
      // 为中日韩全角文字留双倍宽度。能放下时优先保留丢包率、接口及部分故障提示。
      const rows = text.split("\n");
      const labelHeight = rowHeight + (rows.length - 1) * extraRow;
      const units = Math.max(...rows.map((row) => row.replace(/[^\x20-\x7e]/g, "xx").length));
      const width = (small ? compact ? 8 + units * 6.5 : 12 + units * 6.9 : 18 + units * 7.5) * scale;
      // 先找能留白的中点附近的位置。窄屏和短线退回到不相交即可，不能因间距丢掉读数。
      for (const gap of gaps) {
        for (const ratio of candidates) {
          const box = { ...point(ratio), width, height: labelHeight };
          if (!clear(box, link.id, gap)) continue;
          taken.push(box);
          labels.set(link.id, { ratio, text });
          break;
        }
        if (labels.has(link.id)) break;
      }
      if (labels.has(link.id)) break;

      // 短边或交叉点没有空白时，只在附近放一个带引线的读数，不能压到其他节点和连线。
      if (!link.route || !detailed || (text !== captions[captions.length - 1] && !text.includes("不可达"))) continue;
      const offsets = [
        { x: width * .12, y: 0 }, { x: -width * .12, y: 0 },
        { x: width * .26, y: 0 }, { x: -width * .26, y: 0 },
        { x: width * .38, y: 0 }, { x: -width * .38, y: 0 },
        { x: 0, y: -labelHeight * .35 }, { x: 0, y: labelHeight * .35 },
        { x: 0, y: -labelHeight }, { x: 0, y: labelHeight },
        { x: -width * .65, y: 0 }, { x: width * .65, y: 0 },
        { x: -width * .45, y: -labelHeight }, { x: width * .45, y: -labelHeight },
        { x: -width * .45, y: labelHeight }, { x: width * .45, y: labelHeight },
      ];
      if (text === captions[captions.length - 1]) {
        for (const y of [-1.6, 1.6, -2.1, 2.1]) for (const x of [0, -.5, .5]) {
          offsets.push({ x: width * x, y: labelHeight * y });
        }
      }
      for (const ratio of candidates) {
        const p = point(ratio);
        const offset = offsets.find(({ x, y }) => {
          const box = { x: p.x + x, y: p.y + y, width, height: labelHeight };
          if (!clear(box, link.id) || taken.some((b) => through(p, box, b, b.width / 2 + 1, b.height / 2 + 1))) return false;
          taken.push(box);
          return true;
        });
        if (offset) {
          labels.set(link.id, { ratio, text, offset });
          break;
        }
      }
      if (labels.has(link.id)) break;
    }
  }
  return labels;
}
