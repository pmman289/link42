import { land } from "./land";

const TAU = Math.PI * 2;
const degrees = Math.PI / 180;
type Vector = { x: number; y: number; z: number };
type Surface = CanvasRenderingContext2D;

function sphere(latitude: number, longitude: number): Vector {
  const a = latitude * degrees;
  const b = longitude * degrees;
  return { x: Math.cos(a) * Math.sin(b), y: -Math.sin(a), z: Math.cos(a) * Math.cos(b) };
}

// 在纬圈上等距取点，避免极地堆积。地图和弧线都只使用本地静态坐标。
const continents: Vector[] = [];
for (const [latitude, ...intervals] of land) {
  const gap = 1.25 / Math.cos(latitude * degrees);
  for (let i = 0; i < intervals.length; i += 2) {
    for (let j = Math.ceil(intervals[i] / gap); j * gap < intervals[i + 1]; j++) {
      continents.push(sphere(latitude, j * gap));
    }
  }
}

const sites = [
  [31, 121], [1, 104], [36, 140], [-34, 151], [25, 55], [50, 9], [60, 25], [-26, 28],
  [38, -122], [41, -74], [-24, -47], [21, -158], [28, 77], [-6, 107], [52, 105], [22, -100],
].map(([lat, lon]) => sphere(lat, lon));

// 沿大圆弧插值并在中段抬高。背面的弧线也可以越过地平线。
function route(a: Vector, b: Vector, lift: number) {
  const angle = Math.acos(a.x * b.x + a.y * b.y + a.z * b.z);
  return Array.from({ length: 73 }, (_, index) => {
    const t = index / 72;
    const height = (1 + lift * Math.sin(t * Math.PI)) / Math.sin(angle);
    const start = Math.sin((1 - t) * angle) * height;
    const end = Math.sin(t * angle) * height;
    return { x: a.x * start + b.x * end, y: a.y * start + b.y * end, z: a.z * start + b.z * end };
  });
}
const routes = [
  [0, 3, .23], [1, 4, .18], [1, 0, .12], [2, 1, .25], [5, 4, .17], [5, 9, .28],
  [0, 6, .28], [3, 13, .14], [8, 2, .36], [8, 9, .14], [10, 9, .29], [8, 11, .23],
  [11, 3, .31], [4, 7, .2], [0, 12, .19], [12, 5, .18], [14, 2, .14], [15, 10, .2], [7, 10, .28],
].map(([a, b, lift]) => route(sites[a], sites[b], lift));

const grid: Vector[][] = [];
for (let a = -75; a <= 75; a += 15) grid.push(Array.from({ length: 121 }, (_, i) => sphere(a, i * 3)));
for (let b = 0; b < 360; b += 15) grid.push(Array.from({ length: 61 }, (_, i) => sphere(i * 3 - 90, b)));

function disc(ctx: Surface, x: number, y: number, radius: number, color: string | CanvasGradient) {
  ctx.fillStyle = color;
  ctx.beginPath();
  ctx.arc(x, y, radius, 0, TAU);
  ctx.fill();
}

function glow(ctx: Surface, x: number, y: number, size: number, color: string) {
  const glow = ctx.createRadialGradient(x, y, 0, x, y, size);
  glow.addColorStop(0, color + "ff");
  glow.addColorStop(.24, color + "7a");
  glow.addColorStop(1, color + "00");
  disc(ctx, x, y, size, glow);
}

// 固定的星空、刻度和大气层只在画布尺寸变化时绘制。
export function atmosphere(ctx: Surface, r: number) {
  for (let i = 1; i <= 660; i++) {
    const x = Math.sin(i * 32.93) * r * 2.1;
    const y = Math.sin(i * 1.718) * r * 2.1;
    if (x * x + y * y < r * r) continue;
    const size = i % 41 === 0 ? 1.25 : i % 5 === 0 ? .84 : .58;
    disc(ctx, x, y, size, i % 3 ? "#b6d8ff78" : "#fcfcffcc");
    if (size > 1) glow(ctx, x, y, 5, "#468aff");
  }

  const halo = ctx.createRadialGradient(0, 0, r * .97, 0, 0, r * 1.48);
  for (const [offset, value] of [[0, "#85cbff"], [.08, "#497aff85"], [.32, "#3d52fa3d"], [1, "#273aff00"]] as const) {
    halo.addColorStop(offset, value);
  }
  disc(ctx, 0, 0, r * 1.48, halo);
  ctx.strokeStyle = "#91bcff36";
  ctx.lineWidth = .75;
  for (const factor of [1.14, 1.32]) {
    ctx.beginPath();
    ctx.arc(0, 0, r * factor, 0, TAU);
    ctx.stroke();
  }
  ctx.beginPath();
  for (let i = 0; i < 180; i++) {
    const angle = TAU * i / 180;
    const x = Math.cos(angle) * r;
    const y = Math.sin(angle) * r;
    ctx.moveTo(x * 1.14, y * 1.14);
    const ratio = i % 15 === 0 ? 1.176 : 1.151;
    ctx.lineTo(x * ratio, y * ratio);
  }
  ctx.stroke();
  const ocean = ctx.createRadialGradient(-.34 * r, -.52 * r, .04 * r, 0, 0, r);
  for (const [offset, color] of [[0, "#284fb7"], [.47, "#152e80"], [.81, "#0c1851"],
    [.936, "#192872"], [.984, "#4269ea"], [1, "#a7efff"]] as const) {
    ocean.addColorStop(offset, color);
  }
  disc(ctx, 0, 0, r, ocean);
  const veil = ctx.createLinearGradient(-r, 0, r * .7, r);
  veil.addColorStop(0, "#388aff2a");
  veil.addColorStop(.45, "#092a7900");
  veil.addColorStop(1, "#6a34eb7f");
  disc(ctx, 0, 0, r, veil);
}

function camera(longitude: number, tilt: number) {
  const sin = Math.sin(longitude);
  const cos = Math.cos(longitude);
  const low = Math.sin(tilt);
  const high = Math.cos(tilt);
  return ({ x, y, z }: Vector) => {
    const depth = x * sin + z * cos;
    return { x: x * cos - z * sin, y: y * high + depth * low, z: depth * high - y * low };
  };
}

function visible({ x, y, z }: Vector) {
  return z >= 0 || x * x + y * y > 1;
}

export function paintNetwork(ctx: Surface, r: number, time: number, pointerX: number, pointerY: number) {
  const project = camera(1.71 + time * .036 + pointerX * .19, .36 + pointerY * .13);
  ctx.save();
  ctx.rotate(-.18);
  ctx.lineWidth = .75;
  ctx.strokeStyle = "#87bdff3b";
  ctx.beginPath();
  for (const line of grid) {
    let previous = false;
    for (const v of line) {
      const { x, y, z } = project(v);
      if (z > 0) {
        if (previous) ctx.lineTo(x * r, y * r);
        else ctx.moveTo(x * r, y * r);
      }
      previous = z > 0;
    }
  }
  ctx.stroke();

  const ink = ctx.createLinearGradient(-r * .6, -r, r * .7, r);
  ink.addColorStop(0, "#c1f8ff");
  ink.addColorStop(.42, "#73c3ff");
  ink.addColorStop(.77, "#8c9eff");
  ink.addColorStop(1, "#ebd9ff");
  ctx.fillStyle = ink;
  ctx.beginPath();
  for (const v of continents) {
    const { x, y, z } = project(v);
    if (z <= 0) continue;
    const radius = Math.max(.68, r * .0058) * (.52 + .48 * z);
    ctx.moveTo(x * r + radius, y * r);
    ctx.arc(x * r, y * r, radius, 0, TAU);
  }
  ctx.fill();

  routes.forEach((arc, i) => {
    const primary = i % 3 !== 2;
    ctx.strokeStyle = primary ? "#7bebffe0" : "#b0bdff9c";
    ctx.lineWidth = primary ? 1.15 : .85;
    const projected = arc.map(project);
    ctx.beginPath();
    let previous = false;
    for (const v of projected) {
      const here = visible(v);
      if (here) {
        if (previous) ctx.lineTo(v.x * r, v.y * r);
        else ctx.moveTo(v.x * r, v.y * r);
      }
      previous = here;
    }
    ctx.stroke();
    const progress = ((time / (2.9 + i % 4 * .46) + i * .61) % 1) * (arc.length - 1);
    for (let j = 10; j >= 0; j--) {
      const t = progress - j * .48;
      if (t < 0) continue;
      const a = projected[Math.floor(t)];
      const b = projected[Math.ceil(t)];
      if (!visible(a) || !visible(b)) continue;
      const x = (a.x + (b.x - a.x) * (t % 1)) * r;
      const y = (a.y + (b.y - a.y) * (t % 1)) * r;
      if (j === 0) glow(ctx, x, y, 9, "#61e6ff");
      disc(ctx, x, y, 2.1 - j * .16, j ? "#e1ffff99" : "#ffffff");
    }
  });

  sites.forEach((site, i) => {
    const point = project(site);
    if (point.z <= 0) return;
    const x = point.x * r;
    const y = point.y * r;
    const t = (time * .46 + i * .24) % 1;
    const size = Math.max(2.8, r * .015);
    const tint = i % 4 === 2 ? "#a697ff" : "#45deff";
    if (t < .84) {
      ctx.beginPath();
      ctx.arc(x, y, size * (1 + t * 4), 0, TAU);
      ctx.lineWidth = 1.2;
      ctx.globalAlpha = .84 - t;
      ctx.strokeStyle = tint;
      ctx.stroke();
      ctx.globalAlpha = 1;
    }
    glow(ctx, x, y, size * 5.5, tint);
    disc(ctx, x, y, size, "#ffffff");
  });
  ctx.restore();

  for (let i = 0; i < 9; i++) {
    const a = time * (i % 2 ? -.074 : .09) + i * 2.4;
    const orbit = r * (i % 2 ? 1.14 : 1.32);
    const x = Math.cos(a) * orbit;
    const y = Math.sin(a) * orbit;
    if (i % 3 === 0) glow(ctx, x, y, 10, "#7caeff");
    disc(ctx, x, y, i % 3 === 0 ? 2.6 : 1.7, i % 3 === 0 ? "#d6efff" : "#7ba7ec");
  }
}
