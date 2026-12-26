import { useEffect, useRef } from "react";

type Point = readonly [number, number];

// 在同一坐标系中投影地形和链路。插画不使用地理位置、用户数据或外部地图服务。
const stations: Point[] = [[210, 534], [665, 461], [504, 733]];
const routes = [
  { from: 0, to: 1, lift: 282, label: "WireGuard" },
  { from: 1, to: 2, lift: 100, label: "GRE" },
];

function mountain(x: number, depth: number, cx: number, cy: number, width: number, length: number) {
  return Math.exp(-(((x - cx) / width) ** 2 + ((depth - cy) / length) ** 2));
}

function altitude(x: number, depth: number) {
  const offset = Math.sin(depth / 73 + x / 85) * 19 + Math.sin(x / 25 - depth / 34) * 8;
  const crest = depth + offset;
  const hills =
    mountain(x, crest, 195, 540, 146, 121) * 173 +
    mountain(x, crest, 660, 455, 156, 99) * 168 +
    mountain(x, crest, 509, 731, 197, 103) * 164 +
    mountain(x, crest, -18, 694, 218, 115) * 135 +
    mountain(x, crest, 935, 793, 201, 199) * 216 +
    mountain(x, crest, 465, 345, 170, 155) * 62 +
    mountain(x, crest, 39, 964, 251, 109) * 169;
  const texture = Math.cos(x / 52 + depth / 79) * 0.09 + Math.sin(x / 18 + depth / 33) * 0.032;
  return hills * (1 + texture) + 13 * Math.sin(x / 81 + depth / 78) + 8 * Math.sin(x / 59 - depth / 91);
}

function position([x, depth]: Point): Point {
  return [x, depth - altitude(x, depth)];
}

/** 仅在开屏和容器尺寸改变时绘制等高线。每一层遮挡远处的坡面，链路与地形一起缩放。 */
function drawRelief(canvas: HTMLCanvasElement, width: number, height: number) {
  const context = canvas.getContext("2d");
  if (!context || width < 1 || height < 1) return;
  const scale = Math.min(2, window.devicePixelRatio || 1, 2400 / Math.max(width, height));
  canvas.width = Math.round(width * scale);
  canvas.height = Math.round(height * scale);
  const unit = Math.min(width / 760, height / 690);
  context.setTransform(unit * scale, 0, 0, unit * scale,
    (width / 2 - 450 * unit) * scale, (height / 2 - 437 * unit) * scale);
  const start = 450 - width / (2 * unit);
  const end = 900 - start;
  const base = 437 + height / (2 * unit);
  context.lineJoin = "round";
  context.fillStyle = "#0a292a";
  const ink = context.createLinearGradient(0, 170, 0, 960);
  ink.addColorStop(0, "#1b3e40");
  ink.addColorStop(.22, "#58ad99");
  ink.addColorStop(.48, "#509785");
  ink.addColorStop(.72, "#34796e");
  ink.addColorStop(1, "#153638");
  for (let depth = 248; depth <= base + 226; depth += 5.25) {
    const line = new Path2D();
    for (let x = start - 5; x <= end + 5; x += 3.5) {
      line.lineTo(x, depth - altitude(x, depth));
    }
    const ground = new Path2D(line);
    ground.lineTo(end + 6, base + 300);
    ground.lineTo(start - 6, base + 300);
    ground.closePath();
    context.fill(ground);
    context.globalAlpha = Math.min(1, (depth - 248) / 130, Math.max(.22, (base + 98 - depth) / 250));
    context.lineWidth = (depth - 248) % 31.5 === 0 ? 1.22 : .83;
    context.strokeStyle = ink;
    context.stroke(line);
    context.globalAlpha = 1;
  }
}

/** HTML 画布负责静态地形，SVG 只更新两条线上运动的短标记。 */
export default function NetworkTerrain() {
  const ref = useRef<HTMLCanvasElement>(null);
  useEffect(() => {
    const canvas = ref.current;
    if (!canvas) return;
    const observer = new ResizeObserver(([entry]) => drawRelief(canvas, entry.contentRect.width, entry.contentRect.height));
    observer.observe(canvas);
    return () => observer.disconnect();
  }, []);
  const points = stations.map(position);
  return <div className="networkTerrain" aria-hidden="true">
    <canvas ref={ref} />
    <svg viewBox="70 92 760 690" fill="none">
      <defs>
        <radialGradient id="station-light">
          <stop stopColor="#dbffb1" stopOpacity=".47" /><stop offset="1" stopColor="#abfbad" stopOpacity="0" />
        </radialGradient>
      </defs>
      {routes.map(({ from, to, lift, label }) => {
        const [x1, y1] = points[from];
        const [x2, y2] = points[to];
        const cx = (x1 + x2) / 2 + (from ? 238 : -18);
        const cy = Math.min(y1, y2) - lift;
        const path = "M" + x1 + " " + y1 + " Q" + cx + " " + cy + " " + x2 + " " + y2;
        return <g key={label}>
          <path d={path} stroke="#0b292a" opacity=".5" strokeWidth="5" />
          <path d={path} stroke="#c5f8a1" strokeWidth="1.75" />
          <path d={path} className="flight" pathLength="100" stroke="#fff" strokeWidth="3.25"
            strokeDasharray="2 98" strokeLinecap="round" />
          <text x={(x1 + x2 + 2 * cx) / 4 + (from ? 18 : 0)} y={(y1 + y2 + 2 * cy) / 4 - (from ? -25 : 25)}
            textAnchor={from ? "start" : "middle"}>{label}</text>
        </g>;
      })}
      {points.map(([x, y], i) =>
        <g key={i} transform={"translate(" + x + " " + y + ")"}>
          <circle r="45" fill="url(#station-light)" />
          <ellipse rx="32" ry="13" stroke="#ccffbf" strokeOpacity=".58" />
          <ellipse rx="22" ry="9" fill="#173f39" stroke="#cbfbad" strokeWidth="1.25" />
          <circle r="9" fill="#d6ffa8" stroke="#0f3631" strokeWidth="3" />
          <circle r="3" fill="#0a292a" />
        </g>)}
    </svg>
  </div>;
}
