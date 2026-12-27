import { useId, useMemo } from "react";
import { Activity, ChartNoAxesColumn, Link2, Server, TriangleAlert } from "lucide-react";
import { displayNumber, isNodeSelectable } from "./networkOverview";
import { formatLoss, lastProbeSuccess, liveReading, summarizeMonitors, topologySingleEdgeTone } from "./topologyState";
import type { NodeItem, TopologyEdge } from "./types";

type Props = { nodes: NodeItem[]; edges: TopologyEdge[]; showAlerts?: () => void };

// 所有比例的分母都是对应卡片的总数，未采样和暂停的链路保留为灰色。
function Ring({ total, normal, warning = 0, critical = 0 }: {
  total: number; normal: number; warning?: number; critical?: number;
}) {
  if (!total) return null;
  return (
    <svg className="metricRing" viewBox="0 0 48 48" aria-hidden="true" fill="none" strokeWidth="5">
      <circle cx="24" cy="24" r="20" stroke="var(--surface-subtle)" />
      {[normal, warning, critical].map((count, i) => count > 0 && (
        <circle key={i} cx="24" cy="24" r="20" pathLength="100"
          stroke={["currentColor", "var(--orange)", "var(--red)"][i]}
          transform={`rotate(${360 * [0, normal, normal + warning][i] / total - 90} 24 24)`}
          strokeDasharray={`${100 * count / total} 100`} />
      ))}
      <text x="24" y="24" textAnchor="middle" dominantBaseline="central">
        {Math.floor(normal * 100 / total) + "%"}
      </text>
    </svg>
  );
}

// 展示当前各方向的分布，不假设两次轮询之间有历史采样。方向过多时按组取峰值。
function Distribution({ values, bars = false }: { values: number[]; bars?: boolean }) {
  const id = useId();
  if (values.length < 2) return null;
  const count = Math.min(values.length, 16);
  const peaks = Array.from({ length: count }, (_, i) => Math.max(...values.slice(
    Math.floor(i * values.length / count), Math.floor((i + 1) * values.length / count),
  )));
  const peak = Math.max(...peaks) || 1;
  const points = peaks.map((v, i) => ({ x: 4 + 80 * i / (count - 1), y: 32 - v / peak * 27 }));
  const path = points.map(({ x, y }, i) => `${i ? "L" : "M"}${x},${y}`).join(" ");
  return (
    <svg className="metricGraph" viewBox="0 0 88 38" aria-hidden="true" fill="none">
      {bars ? <>
        <path d="M2 32H86" stroke="var(--border-strong)" strokeWidth="1.5" strokeLinecap="round" />
        {points.map(({ x, y }, i) => (
          <rect key={i} x={x - 2} y={y} width="4" height={32 - y} rx="2" fill="currentColor" />
        ))}
      </> : <>
        <defs>
          <linearGradient id={id} x1="0" y1="0" x2="0" y2="1">
            <stop stopColor="currentColor" stopOpacity=".3" />
            <stop offset="1" stopColor="currentColor" stopOpacity="0" />
          </linearGradient>
        </defs>
        <path d={path + " V38 H4 Z"} fill={`url(#${id})`} />
        <path className="metricLine" d={path} pathLength="1" stroke="currentColor" strokeWidth="2"
          strokeLinejoin="round" strokeLinecap="round" />
        {points.map(({ x, y }, i) => <circle key={i} cx={x} cy={y} r="1.6" fill="currentColor" />)}
      </>}
    </svg>
  );
}

function summarize(edges: TopologyEdge[]) {
  const monitors = edges.flatMap((edge) => [edge.local_monitor, edge.peer_monitor]);
  const totals = { healthy: 0, warning: 0, critical: 0, unknown: 0, inactive: 0 };
  for (const edge of edges) totals[topologySingleEdgeTone(edge)]++;
  const latencies: number[] = [];
  const losses: number[] = [];
  for (const summary of monitors) {
    const reading = liveReading(summary);
    if (!reading) continue;
    if (reading.last_latency_ms !== null && lastProbeSuccess(reading)) latencies.push(reading.last_latency_ms);
    losses.push(reading.packet_loss);
  }
  return { ...summarizeMonitors(monitors), ...totals, latencies, losses };
}

export function NetworkStats({ nodes, edges, showAlerts }: Props) {
  const online = nodes.filter(isNodeSelectable).length;
  const { latency, loss, healthy, warning, critical, latencies, losses } = useMemo(() => summarize(edges), [edges]);
  const alerts = critical + warning;
  const remaining = edges.length - healthy - alerts;
  const breakdown = [
    healthy && `${healthy} 条正常`, warning && `${warning} 条波动`, critical && `${critical} 条不可达`,
    remaining && `${remaining} 条未采样或已停用`,
  ].filter(Boolean).join("，");
  const attention = <><TriangleAlert aria-hidden="true" size={12} />{alerts}<span>条需关注</span></>;
  return (
    <section className="networkStats" aria-label="全网统计">
      <div className="statNodes" title={`${online} 个节点在线，${nodes.length - online} 个节点未在线`}>
        <dl><dt><Server />在线节点</dt>
          <dd><span key={online}>{online}</span><small className="statTotal">/ {nodes.length}</small></dd>
        </dl>
        <Ring total={nodes.length} normal={online} />
      </div>
      <div className="statLinks" title={breakdown ? breakdown + "。圆环显示正常链路占比。" : "暂无受管链路"}>
        <dl><dt><Link2 />受管链路</dt><dd><span key={edges.length}>{edges.length}</span>
          {alerts > 0 && (showAlerts
            ? <button type="button" className="statAlert" aria-label={`查看 ${alerts} 条需关注的链路`} onClick={showAlerts}>{attention}</button>
            : <small className="statAlert" title={`${alerts} 条链路需关注`}>{attention}</small>)}
          {breakdown && <span className="srOnly">{breakdown}</span>}
        </dd></dl>
        <Ring total={edges.length} normal={healthy} warning={warning} critical={critical} />
      </div>
      <div className="statLatency" title="仅统计最后一次探测成功且有延迟读数的方向。折线按探测方向排列，超过 16 个方向时分组显示峰值。">
        <dl><dt><Activity />平均延迟</dt><dd><span key={displayNumber(latency)}>{displayNumber(latency)}</span>{latency !== null && <small>ms</small>}</dd></dl>
        <Distribution values={latencies} />
      </div>
      <div className="statLoss" title="按各启用方向的样本数计算全网丢包比例。柱形按探测方向排列，超过 16 个方向时分组显示峰值。">
        <dl><dt><ChartNoAxesColumn />平均丢包率</dt><dd>{loss === null ? "—" : <><span key={formatLoss(loss)}>{formatLoss(loss).slice(0, -1)}</span><small>%</small></>}</dd></dl>
        <Distribution values={losses} bars />
      </div>
    </section>
  );
}
