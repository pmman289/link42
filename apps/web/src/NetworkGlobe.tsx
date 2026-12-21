import { useEffect, useRef } from "react";

const points = [
  [-209, -82], [-61, -152], [168, -110], [91, 35], [-110, 85],
  [208, 133], [-47, 210], [43, -260], [-265, 60], [272, -26],
];

// 底图和光点共用曲线。只让部分线路依次亮起，避免逐帧重绘点阵球面。
const routes = [
  [0, 1, 34], [1, 2, 91, -1.2], [1, 3, 30], [3, 4, 55, -3.6], [0, 4, -59], [1, 4, 40],
  [2, 3, 21], [3, 5, 19], [4, 6, -32], [3, 6, -56, -2.4], [4, 8, -71],
  [0, 7, 123, -4.2], [7, 2, 62], [5, 9, 55, -1.8], [0, 5, 249, 0], [9, 4, -174, -3],
].map(([start, end, bend, delay]) => {
  const [x, y] = points[start];
  const [tx, ty] = points[end];
  const length = Math.hypot(tx - x, ty - y);
  const cx = (x + tx) / 2 + (ty - y) * bend / length;
  const cy = (y + ty) / 2 - (tx - x) * bend / length;
  return { path: `M${x} ${y} Q${cx} ${cy} ${tx} ${ty}`, bright: Math.abs(bend) > 85, delay };
});

/** 静态点阵球面只在首次显示和切换分辨率时绘制。 */
function drawGlobe(ctx: CanvasRenderingContext2D) {
  const tau = Math.PI * 2;
  const radius = 281;
  const scale = ctx.canvas.width / 820;
  ctx.setTransform(scale, 0, 0, scale, 0, 0);
  ctx.clearRect(0, 0, 820, 790);
  ctx.translate(410, 395);

  function dot(x: number, y: number, size: number, color: string | CanvasGradient) {
    ctx.beginPath();
    ctx.arc(x, y, size, 0, tau);
    ctx.fillStyle = color;
    ctx.fill();
  }
  function light(x: number, y: number, size: number, color: string) {
    const glow = ctx.createRadialGradient(x, y, 0, x, y, size);
    glow.addColorStop(0, color);
    glow.addColorStop(1, "transparent");
    dot(x, y, size, glow);
  }

  ctx.save();
  ctx.rotate(-0.32);
  for (const size of [322, 375]) {
    ctx.beginPath();
    ctx.arc(0, 0, size, 0, tau);
    ctx.strokeStyle = "rgba(147,179,255,.16)";
    ctx.lineWidth = 1;
    ctx.stroke();
    for (let i = 0; i < 72; i += 1) {
      const angle = i * tau / 72;
      dot(size * Math.cos(angle), size * Math.sin(angle), i % 9 ? 1.2 : 2.9, "rgba(176,201,255,.48)");
    }
  }
  ctx.restore();

  light(-70, -45, radius * 1.45, "rgba(97,105,255,.8)");
  const sphere = ctx.createRadialGradient(109, 152, 12, 74, 80, 393);
  sphere.addColorStop(0, "#111835");
  sphere.addColorStop(0.63, "#1a2861");
  sphere.addColorStop(0.84, "#3045a6");
  sphere.addColorStop(1, "#7897ff");
  ctx.shadowColor = "#5262ff";
  ctx.shadowBlur = 87;
  dot(0, 0, radius, sphere);
  ctx.shadowBlur = 0;

  ctx.save();
  ctx.rotate(-0.42);
  for (let row = -78; row <= 78; row++) {
    const lat = row * Math.PI / 158;
    const ring = Math.cos(lat);
    const y = Math.sin(lat);
    const steps = Math.ceil(307 * ring);
    for (let col = 0; col < steps; col++) {
      const lon = col * tau / steps;
      const x = Math.sin(lon) * ring;
      const z = Math.cos(lon) * ring;
      const ty = y * 0.91 + z * 0.415;
      const tz = z * 0.91 - y * 0.415;
      if (tz < 0) continue;
      const wave = Math.sin(7 * lon + 4 * lat) * Math.cos(6 * lat - lon * 2) + 0.48 * Math.cos(12 * lon + 9 * lat);
      const strength = Math.max(0.1, Math.min(1, 0.56 - x * 0.21 - ty * 0.24 + wave * 0.35));
      dot(x * radius, ty * radius, (0.6 + strength) * (0.55 + 0.5 * tz), `rgba(184,216,255,${strength})`);
    }
  }
  ctx.restore();

  for (const { path, bright } of routes) {
    ctx.strokeStyle = bright ? "#a5f6ff" : "rgba(195,219,255,.66)";
    ctx.lineWidth = bright ? 1.8 : 1.2;
    ctx.stroke(new Path2D(path));
  }
  points.forEach(([x, y], i) => {
    const key = [0, 1, 3, 4, 5].includes(i);
    light(x, y, key ? 41 : 26, key ? "#6bcdff" : "#8e9fff");
    dot(x, y, key ? 12 : 8, "rgba(181,231,255,.24)");
    dot(x, y, key ? 5.5 : 3.8, key ? "#eaffff" : "#fff");
  });
}

export default function NetworkGlobe() {
  const canvas = useRef<HTMLCanvasElement>(null);
  useEffect(() => {
    const element = canvas.current;
    if (!element) return;
    const observer = new ResizeObserver(() => {
      if (!element.clientWidth) return;
      const scale = element.clientWidth > 570 ? 2 : 1;
      if (element.width === 820 * scale && element.dataset.rendered) return;
      element.width = 820 * scale;
      element.height = 790 * scale;
      const context = element.getContext("2d");
      if (context) drawGlobe(context);
      element.dataset.rendered = "true";
    });
    observer.observe(element);
    return () => observer.disconnect();
  }, []);
  return (
    <div className="networkGlobe" aria-hidden="true">
      <canvas ref={canvas} width={820} height={790} />
      <svg viewBox="-410 -395 820 790" fill="none" strokeLinecap="round">
        {routes.map(({ path, delay }) => delay !== undefined && (
          <g key={path} style={{ animationDelay: `${delay}s` }}>
            <path d={path} pathLength="100" stroke="#76e6ff" strokeWidth="8" strokeDasharray="5 110" opacity=".48" />
            <path d={path} pathLength="100" stroke="white" strokeWidth="5" strokeDasharray=".25 110" />
          </g>
        ))}
      </svg>
    </div>
  );
}
