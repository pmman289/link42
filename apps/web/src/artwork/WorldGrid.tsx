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

// 仅作底纹。自动布局和用户拖动的位置均与真实经纬度无关。
export function WorldGrid() {
  return (
    <svg className="worldGrid" viewBox="-180 -84 360 146" aria-hidden="true" preserveAspectRatio="xMidYMid meet">
      <path d={outline} fill="none" stroke="currentColor" strokeWidth="1.12" strokeDasharray=".01 2.49" strokeLinecap="round" />
    </svg>
  );
}
