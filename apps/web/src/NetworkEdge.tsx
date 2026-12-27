import { createContext, useContext } from "react";
import { EdgeLabelRenderer, type Edge as FlowEdge, type EdgeProps } from "@xyflow/react";
import { curvePath, curvePoint, linkCurve } from "./topologyCurves";
import { COMPACT_HEIGHT, COMPACT_WIDTH, NODE_HEIGHT, NODE_WIDTH } from "./topologyLayout";
import type { TopologyTone } from "./topologyState";
import type { TopologyDisplayEdge } from "./types";

export const HighlightedFeatures = createContext<ReadonlySet<string> | null>(null);

export type NetworkEdgeData = TopologyDisplayEdge & {
  tone: TopologyTone;
  caption: string;
  ratio?: number;
  radial: boolean;
  compact: boolean;
  animate: boolean;
};

export function NetworkEdge({
  id, sourceX, sourceY, targetX, targetY, data, label,
}: EdgeProps<FlowEdge<NetworkEdgeData>>) {
  const related = useContext(HighlightedFeatures)?.has(id);
  if (!data) return null;
  const { tone, caption, compact, radial } = data;
  const curve = linkCurve({ x: sourceX, y: sourceY }, { x: targetX, y: targetY },
    compact ? COMPACT_WIDTH : NODE_WIDTH, compact ? COMPACT_HEIGHT : NODE_HEIGHT, radial);
  const path = curvePath(curve);
  const length = Math.hypot(curve.d.x - curve.a.x, curve.d.y - curve.a.y);
  const point = curvePoint(curve, data.ratio ?? .5);
  const className = `topologyEdge ${tone}${related ? " related" : ""}`;
  const live = tone === "healthy" || tone === "warning";
  const breaks = tone === "critical" ? Math.min(60, Math.max(1, Math.floor(length / 24))) : 0;
  const delay = ((data.local_node_id * 13 + data.peer_node_id * 17) % 31) / 31;
  const duration = Math.max(2.3, Math.min(5.8, length / 98));
  return (
    <>
      <g className={className}>
        <title>{caption}</title>
        <path className="react-flow__edge-path topologyEdgePath" d={path} />
        {curve.docked && [curve.a, curve.d].map(({ x, y }, index) => (
          <circle className="edgePort" key={index} cx={x} cy={y} r="3.5" />
        ))}
        {live && (data.animate || related) && (
          <g className="edgeSignal" style={{ animationDuration: duration + "s", animationDelay: -delay * duration + "s" }}>
            <path className="signalTail" d={path} pathLength="100" />
            <path className="signalHalo" d={path} pathLength="100" />
            <path className="signalHead" d={path} pathLength="100" />
          </g>
        )}
        {Array.from({ length: breaks }, (_, index) => {
          const { x, y } = curvePoint(curve, (index + .5) / breaks);
          return <path key={index} className="edgeBreak" transform={`translate(${x} ${y})`} d="M-3 -3l6 6m0 -6-6 6" />;
        })}
        <path className="react-flow__edge-interaction topologyEdgeInteraction" d={path} />
      </g>
      {label && <EdgeLabelRenderer>
        <div className={`topologyEdgeLabel nodrag nopan ${className}`} data-link-id={id}
          title={caption} style={{ transform: `translate(-50%, -50%) translate(${point.x}px, ${point.y}px)` }}>
          {label}
        </div>
      </EdgeLabelRenderer>}
    </>
  );
}
