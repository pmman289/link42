import { COMPACT_HEIGHT, COMPACT_WIDTH, NODE_HEIGHT, NODE_WIDTH, type Position } from "./topologyLayout";
import { curvePoint, linkCurve } from "./topologyCurves";
import { through } from "./topology/arrange";
import type { Route } from "./topology/routes";

type Box = Position & { width: number; height: number };
type Link = {
  id: string; local_node_id: number; peer_node_id: number; link_count: number; caption: string;
  route?: Route; priority?: number; brief?: string;
};
type Label = { ratio: number; text: string };

const ratios = [.5, .4, .6, .3, .7, .2, .8];
const outerRatios = [.67, .6, .75, .5, .4, .33, .25, .2, .8];

function overlaps(a: Box, b: Box) {
  return Math.abs(a.x - b.x) * 2 < a.width + b.width + 6
    && Math.abs(a.y - b.y) * 2 < a.height + b.height + 6;
}

// 横向分带索引。复用绘制路径的采样点，未显示指标的线也不能被别人的标签盖住。
function routeObstacles(links: Link[], labelHeight: number) {
  type Segment = { id: string; a: Position; b: Position };
  const bands = new Map<number, Segment[]>();
  const band = (y: number) => Math.floor(y / 96);
  const margin = labelHeight / 2 + 2;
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
  return (box: Box, current: string) => {
    const hit = ({ id, a, b }: Segment) => id !== current && through(a, b, box, box.width / 2 + 2, margin);
    return bands.get(band(box.y))?.some(hit) || long.some(hit);
  };
}

/** 以节点中心为坐标原点标记各条线的可用位置。先安排告警和并行线，同级优先短边。 */
export function layoutLabels(
  nodes: { id: string; position: Position }[], links: Link[], compact: boolean, radial = false, zoom = 1,
) {
  const width = compact ? COMPACT_WIDTH : NODE_WIDTH;
  const height = compact ? COMPACT_HEIGHT : NODE_HEIGHT;
  const byId = new Map(nodes.map(({ id, position }) => [Number(id), position]));
  const taken: Box[] = nodes.map(({ position }) => ({ ...position, width, height }));
  const labels = new Map<string, Label>();
  const scale = Math.min(1, zoom);
  const labelHeight = 24 / scale;
  const blocked = routeObstacles(links, labelHeight);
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
  for (const { link, point } of lines) {
    const captions = [link.caption];
    if (link.brief) captions.push(link.brief);
    else if (link.link_count > 1) captions.push(`${link.link_count} 条链路`);
    for (const text of captions) {
      // 为中日韩全角文字留双倍宽度。缺少显示空间时，连线本身仍提供完整标题及键盘入口。
      const labelWidth = 20 + text.replace(/[^\x20-\x7e]/g, "xx").length * 7.5;
      const ratio = (radial ? outerRatios : ratios).find((value) => {
        const box = { ...point(value), width: labelWidth / scale, height: labelHeight };
        if (taken.some((other) => overlaps(box, other)) || blocked(box, link.id)) return false;
        taken.push(box);
        return true;
      });
      if (ratio !== undefined) {
        labels.set(link.id, { ratio, text });
        break;
      }
    }
  }
  return labels;
}
