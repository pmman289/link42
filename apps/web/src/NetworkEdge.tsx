import { createContext, useContext } from "react";
import { EdgeLabelRenderer, type Edge as FlowEdge, type EdgeProps } from "@xyflow/react";
import type { TopologyTone } from "./topologyState";
import type { Position } from "./topologyLayout";
import type { Route } from "./topology/routes";

export type Highlight = { active: string; related: ReadonlySet<string> };
export const HighlightedFeatures = createContext<Highlight | null>(null);

export type NetworkEdgeData = {
  pairId: string;
  tunnelId?: string;
  tone: TopologyTone;
  caption: string;
  readout: string;
  ratio?: number;
  offset?: Position;
  route: Route;
};

export function NetworkEdge({ id, target, data, label }: EdgeProps<FlowEdge<NetworkEdgeData>>) {
  const highlight = useContext(HighlightedFeatures);
  if (!data) return null;
  const { tone, caption, route } = data;
  const { path, point } = route;
  const related = highlight?.related.has(id);
  const anchor = point(data.ratio ?? .5);
  const x = anchor.x + (data.offset?.x ?? 0), y = anchor.y + (data.offset?.y ?? 0);
  const className = `topologyEdge ${tone}${related ? " related" : ""}`;
  const text = label || (highlight?.active === id ? data.readout : "");
  const live = tone === "healthy" || tone === "warning";
  const breaks = tone !== "critical" ? [] : route.length > 240 ? [.32, .68] : [.5];
  return (
    <>
      <g className={className}>
        <title>{caption}</title>
        <path className="react-flow__edge-path topologyEdgePath" d={path} />
        {data.offset && <g className="labelLeader">
          <line x1={anchor.x} y1={anchor.y} x2={x} y2={y} />
          <circle cx={anchor.x} cy={anchor.y} r="2.5" />
        </g>}
        {route.docked && [point(0), point(1)].map((port, index) => (
          <circle className="edgePort" key={index} cx={port.x} cy={port.y} r="3.5" />
        ))}
        {live && related && highlight && <g key={highlight.active} className="edgeSignal" data-reverse={highlight.active === target}>
          <path className="signalTail" d={path} pathLength="100" />
          <path className="signalHalo" d={path} pathLength="100" />
          <path className="signalHead" d={path} pathLength="100" />
        </g>}
        {breaks.map((ratio) => {
          const pos = point(ratio);
          return <path key={ratio} className="edgeBreak" transform={`translate(${pos.x} ${pos.y})`} d="M-4 -4l8 8m0 -8-8 8" />;
        })}
        <path className="react-flow__edge-interaction topologyEdgeInteraction" d={path} />
      </g>
      {text && <EdgeLabelRenderer>
        <div className={`topologyEdgeLabel nodrag nopan ${className}`} data-link-id={id}
          title={caption} style={{ transform: `translate(-50%, -50%) translate(${x}px, ${y}px) scale(var(--label-scale))` }}>
          {text}
        </div>
      </EdgeLabelRenderer>}
    </>
  );
}
