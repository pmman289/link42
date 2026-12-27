import { useId, useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent, type PointerEvent } from "react";
import { formatDateTime } from "./dateTime";
import { monitorPaths, monitorSeries, nearestSample } from "./monitorSeries";
import type { LinkMonitorSample } from "./types";

const left = 54;
const top = 16;
const height = 174;

function tickLabel(time: number, duration: number) {
  const date = new Date(time);
  const pad = (n: number) => String(n).padStart(2, "0");
  const clock = `${pad(date.getHours())}:${pad(date.getMinutes())}`;
  if (duration < 120_000) return `${clock}:${pad(date.getSeconds())}`;
  if (duration < 86_400_000) return clock;
  const day = `${date.getMonth() + 1}/${date.getDate()}`;
  return duration < 4 * 86_400_000 ? `${day} ${clock}` : day;
}

export default function MonitorChart({ samples, interval }: { samples: LinkMonitorSample[]; interval: number }) {
  const root = useRef<HTMLDivElement>(null);
  const gradient = useId();
  const [width, setWidth] = useState(600);
  const [index, setIndex] = useState<number | null>(null);
  useLayoutEffect(() => {
    const element = root.current;
    if (!element) return;
    const measure = () => setWidth(Math.max(1, element.clientWidth - left - 16));
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(element);
    return () => observer.disconnect();
  }, []);
  const { points, ceiling, timed, duration } = useMemo(() => monitorSeries(samples, interval), [samples, interval]);
  const paths = useMemo(() => monitorPaths(points, ceiling, width, height), [points, ceiling, width]);
  const last = points.length - 1;
  if (last < 0) return null;
  const active = Math.min(index ?? last, last);
  const point = points[active];
  const sample = samples[active];
  const x = point.x * width;
  const y = point.latency !== null ? (1 - point.latency / ceiling) * height : point.success ? height + 6 : height;
  const time = formatDateTime(sample.checked_at);
  const value = !point.success ? sample.error || "无响应"
    : point.latency === null ? "可达，未记录延迟" : `${Number(point.latency.toFixed(2))} ms`;
  const description = [
    paths.loss && "图表底部的红线表示无响应的样本。",
    paths.untimed && "横轴下方的灰线表示探测成功但未记录延迟。",
  ].filter(Boolean).join("");
  const ticks = Math.min(last, Math.max(1, Math.floor(width / 104)), 8);

  function read(event: PointerEvent<HTMLDivElement>) {
    const offset = event.clientX - event.currentTarget.getBoundingClientRect().left - left;
    setIndex(nearestSample(points, offset / width));
  }

  function move(event: KeyboardEvent<HTMLDivElement>) {
    const keys: Record<string, number> = {
      Home: 0, End: last, ArrowLeft: active - 1, ArrowRight: active + 1,
      ArrowUp: active + 1, ArrowDown: active - 1, PageUp: active + 10, PageDown: active - 10,
    };
    if (typeof keys[event.key] !== "number") return;
    event.preventDefault();
    setIndex(Math.min(last, Math.max(0, keys[event.key])));
  }

  return (
    <div ref={root} className="monitorChart" role="slider" tabIndex={0}
      aria-label="延迟样本，使用左右方向键查看" aria-valuemin={1} aria-valuemax={points.length}
      aria-description={description || undefined}
      aria-valuenow={active + 1} aria-valuetext={`${time}，${value}`} onKeyDown={move}
      onPointerMove={read} onPointerDown={read} onPointerLeave={(event) => {
        if (event.pointerType === "mouse") setIndex(null);
      }} onFocus={() => setIndex((i) => i ?? last)} onBlur={() => setIndex(null)}>
      <svg width="100%" height={height + top + 35} aria-hidden="true">
        <defs>
          <linearGradient id={gradient} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="var(--accent)" stopOpacity=".26" />
            <stop offset="100%" stopColor="var(--accent)" stopOpacity=".015" />
          </linearGradient>
        </defs>
        <g transform={`translate(${left}, ${top})`}>
          {[0, 1, 2, 3, 4].map((i) => (
            <g key={i} transform={`translate(0, ${i * height / 4})`}>
              <line x1="0" x2={width} stroke="var(--border)" strokeDasharray={i === 4 ? "none" : "4 4"} />
              <text textAnchor="end" x="-9" y="4">{Number((ceiling * (1 - i / 4)).toPrecision(4))} ms</text>
            </g>
          ))}
          {Array.from({ length: ticks + 1 }, (_, i) => {
            const ratio = ticks ? i / ticks : .5;
            const label = timed ? tickLabel(points[0].time + ratio * duration, duration)
              : last ? `#${1 + Math.round(ratio * last)}` : time;
            return <text key={i} x={width * ratio} y={height + 23} textAnchor={ratio === 0 ? "start" : ratio === 1 ? "end" : "middle"}>{label}</text>;
          })}
          <path d={paths.fill} fill={`url(#${gradient})`} />
          <path d={paths.stroke} fill="none" stroke="var(--accent)" strokeWidth="2" strokeLinejoin="round" strokeLinecap="round" />
          <path d={paths.loss} stroke="var(--red)" strokeWidth="3" />
          <path d={paths.untimed} stroke="var(--muted)" strokeWidth="3" />
          {index !== null && <path d={`M${x},0V${height}`} stroke="var(--muted)" strokeDasharray="3 3" />}
          <circle className="sampleHalo" cx={x} cy={y} r={index === null ? 7 : 9}
            fill={!point.success ? "var(--red)" : point.latency === null ? "var(--neutral)" : "var(--accent)"} opacity=".15" />
          <circle cx={x} cy={y} r={index === null ? 3.5 : 4.5}
            fill={!point.success ? "var(--red)" : point.latency === null ? "var(--muted)" : "var(--accent)"}
            stroke="var(--surface)" strokeWidth={2} />
        </g>
      </svg>
      {paths.untimed && <small className="muted">{description}</small>}
      {index !== null && (
        <div className="monitorTooltip" style={{
          left: `clamp(0px, ${x + left - 90}px, 100% - 180px)`, top: y > height / 2 ? 8 : "auto",
          bottom: y > height / 2 ? "auto" : 42,
        }}>
          <small>{time}</small>
          <strong>{value}</strong>
        </div>
      )}
    </div>
  );
}
