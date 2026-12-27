import { land } from "./land";

const bands: string[] = [];
for (const [latitude, ...bounds] of land) {
  if (latitude < -60 || latitude % 2.5 !== 0) continue;
  for (let i = 0; i < bounds.length; i += 2) {
    const start = Math.ceil(bounds[i] / 2.5) * 2.5;
    if (start < bounds[i + 1]) bands.push(`M${start} ${-latitude}H${bounds[i + 1]}`);
  }
}
const outline = bands.join("");

// 仅作底纹。地域拟合保持相对方位，不使用这张底图的投影比例。
export function WorldGrid() {
  return (
    <svg className="worldGrid" viewBox="-180 -84 360 146" aria-hidden="true" preserveAspectRatio="xMidYMid meet">
      <path d={outline} fill="none" stroke="currentColor" strokeWidth="1.12" strokeDasharray=".01 2.49" strokeLinecap="round" />
    </svg>
  );
}
