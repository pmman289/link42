import { COMPACT_HEIGHT, COMPACT_WIDTH, NODE_HEIGHT, NODE_WIDTH, type Position } from "./topologyLayout";
import { curvePoint, linkCurve } from "./topologyCurves";

type Box = Position & { width: number; height: number };
type Link = { id: string; local_node_id: number; peer_node_id: number; link_count: number; caption: string };
type Label = { ratio: number; text: string };

const ratios = [.5, .4, .6, .3, .7, .2, .8];
const outerRatios = [.67, .6, .75, .5, .4, .33, .25, .2, .8];

function overlaps(a: Box, b: Box) {
  return Math.abs(a.x - b.x) * 2 < a.width + b.width + 6
    && Math.abs(a.y - b.y) * 2 < a.height + b.height + 6;
}

/** 以节点中心为坐标原点标记各条线的可用位置。短边的选择少，优先安排。 */
export function layoutLabels(nodes: { id: string; position: Position }[], links: Link[], compact: boolean, radial = false) {
  const width = compact ? COMPACT_WIDTH : NODE_WIDTH;
  const height = compact ? COMPACT_HEIGHT : NODE_HEIGHT;
  const byId = new Map(nodes.map(({ id, position }) => [Number(id), position]));
  const taken: Box[] = nodes.map(({ position }) => ({ ...position, width, height }));
  const labels = new Map<string, Label>();
  const lines = links.flatMap((link) => {
    const start = byId.get(link.local_node_id);
    const end = byId.get(link.peer_node_id);
    if (!start || !end) return [];
    const dx = end.x - start.x;
    const dy = end.y - start.y;
    return [{ link, curve: linkCurve(start, end, width, height, radial), length: Math.hypot(dx, dy) }];
  });
  lines.sort((a, b) => a.length - b.length || a.link.id.localeCompare(b.link.id));
  for (const { link, curve } of lines) {
    const captions = [link.caption];
    if (link.link_count > 1) captions.push(`${link.link_count} 条链路`);
    for (const text of captions) {
      // 为中日韩全角文字留双倍宽度。缺少显示空间时，连线本身仍提供完整标题及键盘入口。
      const labelWidth = 20 + text.replace(/[^\x20-\x7e]/g, "xx").length * 7.5;
      const ratio = (radial ? outerRatios : ratios).find((value) => {
        const box = { ...curvePoint(curve, value), width: labelWidth, height: 28 };
        if (taken.some((other) => overlaps(box, other))) return false;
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
