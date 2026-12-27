import type { Position } from "../topologyLayout";
import type { GeoArea } from "./geography";

type Size = { width: number; height: number };

const sidePercent = 4, top = 22, bottom = 67;
export const fitPadding = { top: `${top}px`, bottom: `${bottom}px`, x: `${sidePercent}%` } as const;

// 地域框左右留出边距，上下还要容纳地域标题。
function stretch(span: number, available: number, zoom: number, inset: number) {
  return span ? Math.max(1, Math.min(2.2, (available / zoom - inset) / span)) : 1;
}

export function canvasSpacing(slots: Position[], canvas: Size, card: Size) {
  let sx = 1, sy = 1;
  // 从自动槽位计算比例，拖动、保存手动坐标和轮询都不应带动其他节点。
  if (slots.length >= 8 && canvas.width && canvas.height) {
    const xs = slots.map((p) => p.x), ys = slots.map((p) => p.y);
    const dx = Math.max(...xs) - Math.min(...xs), dy = Math.max(...ys) - Math.min(...ys);
    const w = canvas.width * (1 - sidePercent * 2 / 100), h = Math.max(1, canvas.height - top - bottom);
    const insetX = card.width + 44, insetY = card.height + 72;
    // 目标约 15% 的可用面积给卡片，其余用于连线和读数。只增大间隔，不拉伸卡片。
    const target = Math.sqrt(w * h / (slots.length * card.width * card.height * 6.5));
    const zoom = Math.min(.94, Math.max(.64, target), w / (dx + insetX), h / (dy + insetY));
    sx = stretch(dx, w, zoom, insetX);
    sy = stretch(dy, h, zoom, insetY);
  }
  return {
    sx, sy,
    project: ({ x, y }: Position) => ({ x: x * sx, y: y * sy }),
    restore: ({ x, y }: Position) => ({ x: x / sx, y: y / sy }),
    area(a: GeoArea, points: Position[]): GeoArea | null {
      const members = points.filter((p) => p.x >= a.x && p.x + card.width <= a.x + a.width &&
        p.y >= a.y && p.y + card.height <= a.y + a.height);
      if (members.length !== a.count || !members.length) return null;
      const xs = members.map((p) => p.x * sx), ys = members.map((p) => p.y * sy);
      // 地域标题靠近成员，避免单节点的区域占满整列。
      const x = Math.max(a.x * sx, Math.min(...xs) - 36);
      const y = Math.max(a.y * sy, Math.min(...ys) - 60);
      const right = Math.min((a.x + a.width - card.width) * sx, Math.max(...xs) + 36);
      const bottom = Math.min((a.y + a.height - card.height) * sy, Math.max(...ys) + 28);
      return { ...a, x, y, width: right - x + card.width, height: bottom - y + card.height };
    },
  };
}
