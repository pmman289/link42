import { useCallback, useContext, useEffect, useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent } from "react";
import { Eye, EyeOff, Hand, Minus, Plus, Scan } from "lucide-react";
import { MotionButton } from "./Motion";
import { HighlightedFeatures, NetworkEdge, type NetworkEdgeData } from "./NetworkEdge";
import { WorldGrid } from "./artwork/WorldGrid";
import { layoutLabels } from "./topologyLabels";
import { NodeIcon } from "./NodeDirectory";
import { COMPACT_HEIGHT, COMPACT_WIDTH, layoutTopology, NODE_HEIGHT, NODE_WIDTH } from "./topologyLayout";
import {
  getNodesBounds, getViewportForBounds, Handle, Position, ReactFlow, useReactFlow, useStore,
  type Edge as FlowEdge, type EdgeMouseHandler, type EdgeTypes,
  type Node as FlowNode, type NodeProps, type OnNodeDrag,
} from "@xyflow/react";
import { groupTopologyEdges, topologyEdgeReading } from "./topologyState";
import type { TopologyDisplayEdge, TopologyNode, TopologyResponse } from "./types";

// 选择拓扑节点展示的首选地址。
function topologyNodeEndpoint(node: TopologyNode) {
  return node.topology_endpoint || node.endpoint_ips[0] || node.hostname || "未配置地址";
}

type TopologyNodePosition = {
  x: number;
  y: number;
};

function NetworkNode({ id, data }: NodeProps<FlowNode<{ item: TopologyNode }>>) {
  const related = useContext(HighlightedFeatures)?.has(id);
  const node = data.item;
  const address = topologyNodeEndpoint(node);
  return (
    <div className={related ? "topologyNode related" : "topologyNode"}>
      <Handle id="center" type="source" position={Position.Top} className="topologyCenterHandle" isConnectable={false} />
      <Handle id="center" type="target" position={Position.Top} className="topologyCenterHandle" isConnectable={false} />
      <NodeIcon node={node} />
      <span className="nodeText">
        <strong title={node.name}>{node.name}</strong>
        <small title={address}>{address}</small>
      </span>
    </div>
  );
}

const nodeTypes = { network: NetworkNode };
const fitOptions = { minZoom: .12, maxZoom: 1.08, padding: { top: "24px", bottom: "66px", x: "4%" } } as const;

// 仅用户主动调整视口时插值，初始适配和画布尺寸变化直接就位。
function cameraOptions() {
  return { duration: document.documentElement.dataset.motion === "on" ? 360 : 0 };
}

function MapTools({ nodes, layoutKey, labels, toggle }: {
  nodes: FlowNode[];
  layoutKey: string;
  labels: boolean;
  toggle: () => void;
}) {
  const { zoomIn, zoomOut, setViewport, viewportInitialized } = useReactFlow();
  const zoom = useStore((state) => state.transform[2]);
  const lastFit = useRef("");
  const width = useStore((state) => state.width);
  const height = useStore((state) => state.height);

  // 受控节点已有明确尺寸，直接用边界适配画布，无需等待拖动或下一次节点变更。
  const fit = useCallback((options?: { duration: number }) => {
    const { minZoom, maxZoom, padding } = fitOptions;
    void setViewport(getViewportForBounds(getNodesBounds(nodes), width, height, minZoom, maxZoom, padding), options);
  }, [nodes, width, height, setViewport]);

  useLayoutEffect(() => {
    const key = `${width}:${height}:${layoutKey}`;
    if (!viewportInitialized || !width || !height || lastFit.current === key) return;
    lastFit.current = key;
    fit();
  }, [fit, width, height, viewportInitialized, layoutKey]);

  return (
    <div className="mapTools nodrag nopan" aria-label="拓扑视图控制" role="group">
      <button type="button" aria-label="缩小" title="缩小" onClick={() => void zoomOut(cameraOptions())} disabled={zoom <= .12}><Minus size={15} /></button>
      <output aria-label="缩放比例">{Math.round(zoom * 100)}%</output>
      <button type="button" aria-label="放大" title="放大" onClick={() => void zoomIn(cameraOptions())} disabled={zoom >= 2}><Plus size={15} /></button>
      <i />
      <button type="button" aria-label="适应画布" title="适应画布" onClick={() => fit(cameraOptions())}><Scan size={16} /></button>
      <i />
      <button type="button" aria-pressed={labels} aria-label="显示链路指标" title={labels ? "隐藏链路指标" : "显示链路指标"} onClick={toggle}>
        {labels ? <Eye size={16} /> : <EyeOff size={16} />}
      </button>
      <MotionButton />
    </div>
  );
}

const topologyEdgeTypes = { network: NetworkEdge } satisfies EdgeTypes;

// 画布的连线在 SVG 里，指标在 React Flow 的独立浮层里。两者共享焦点和悬停样式。
function featureId(target: EventTarget | null) {
  if (!(target instanceof Element)) return null;
  const item = target.closest("[data-link-id], .react-flow__node, .react-flow__edge");
  return item?.getAttribute("data-link-id") ?? item?.getAttribute("data-id") ?? null;
}

type CanvasProps = {
  topology: TopologyResponse;
  resetVersion: number;
  theme: "dark" | "light";
  extraClassName?: string;
  topologyDraftPositions: Record<number, TopologyNodePosition>;
  openTopologyNode: (nodeId: number) => void;
  openTopologyEdge: (edge: TopologyDisplayEdge) => void;
  handleTopologyNodeDrag: OnNodeDrag;
  handleTopologyNodeDragStop: OnNodeDrag;
};

export default function TopologyCanvas({
  topology, resetVersion, theme, extraClassName, topologyDraftPositions, openTopologyNode, openTopologyEdge,
  handleTopologyNodeDrag, handleTopologyNodeDragStop,
}: CanvasProps) {
  const [labels, setLabels] = useState(true);
  const root = useRef<HTMLDivElement>(null);
  const [portrait, setPortrait] = useState(() => window.innerWidth < 630);
  const [hovered, setHovered] = useState<string | null>(null);
  const [focused, setFocused] = useState<string | null>(null);
  const highlight = hovered ?? focused;
  const radial = topology.nodes.length > 7;

  useEffect(() => {
    if (!root.current) return;
    const observer = new ResizeObserver(([entry]) => setPortrait(entry.contentRect.width < 630));
    observer.observe(root.current);
    const visibility = new IntersectionObserver(([entry]) => {
      entry.target.toggleAttribute("data-offscreen", !entry.isIntersecting);
    });
    visibility.observe(root.current);
    return () => { observer.disconnect(); visibility.disconnect(); };
  }, []);

  const positions = useMemo(() => layoutTopology(topology.nodes, topology.edges, portrait),
    [topology.nodes, topology.edges, portrait]);
  const compact = portrait && topology.nodes.length > 2;
  const topologyFlowNodes = useMemo<FlowNode[]>(() =>
    topology.nodes.map((node) => ({
      id: String(node.id),
      type: "network",
      position: topologyDraftPositions[node.id] || positions[node.id],
      data: { item: node },
      width: compact ? COMPACT_WIDTH : NODE_WIDTH,
      height: compact ? COMPACT_HEIGHT : NODE_HEIGHT,
      ariaLabel: `${node.name} ${topologyNodeEndpoint(node)}，状态${node.status === "online" ? "在线" : "未在线"}，地域${node.region || "未设置"}。`,
      ariaRole: "button",
      draggable: true,
      className: node.status === "online" ? "topologyFlowNode online" : "topologyFlowNode",
    })), [topology.nodes, topologyDraftPositions, positions, compact]);

  const nodeNames = useMemo(() => new Map(topology.nodes.map((node) => [node.id, node.name])), [topology.nodes]);
  const topologyDisplayEdges = useMemo(() => groupTopologyEdges(topology.edges), [topology.edges]);
  const edgeDetails = useMemo(() => topologyDisplayEdges.map((edge) => ({
    ...edge, ...topologyEdgeReading(edge),
  })), [topologyDisplayEdges]);
  const topologyFlowEdges = useMemo<FlowEdge<NetworkEdgeData>[]>(() => {
    const placements = labels ? layoutLabels(topologyFlowNodes, edgeDetails, compact, radial) : undefined;
    return edgeDetails.map((edge) => {
      const { tone, description } = edge;
      const placement = placements?.get(edge.id);
      return {
        id: edge.id,
        source: String(edge.local_node_id),
        target: String(edge.peer_node_id),
        sourceHandle: "center",
        targetHandle: "center",
        type: "network",
        label: placement?.text,
        animated: false,
        className: `topologyEdge ${tone}`,
        ariaLabel: `${nodeNames.get(edge.local_node_id) || edge.local_node_id} 与 ${nodeNames.get(edge.peer_node_id) || edge.peer_node_id} 的连接，${description}。按 Enter 或空格键打开连接详情。`,
        ariaRole: "button",
        data: { ...edge, ratio: placement?.ratio, compact, radial, animate: edgeDetails.length <= 48 },
      };
    });
  }, [topologyFlowNodes, compact, radial, edgeDetails, nodeNames, labels]);

  // 仅改变展示上下文。替换 React Flow 节点会使其重新测量，悬停时连线和指标会短暂消失。
  const { related, hint } = useMemo(() => {
    const original = { related: null, hint: "" };
    if (!highlight) return original;
    const related = new Set([highlight]);
    let count = 0;
    let feature = "";
    for (const edge of topologyFlowEdges) {
      if (!edge.data || ![edge.id, edge.source, edge.target].includes(highlight)) continue;
      related.add(edge.id).add(edge.source).add(edge.target);
      count++;
      if (edge.id === highlight) {
        feature = `${nodeNames.get(+edge.source)} ↔ ${nodeNames.get(+edge.target)} · ${edge.data.caption}`;
      }
    }
    const name = nodeNames.get(Number(highlight));
    return name || feature ? { related, hint: feature || `${name} · ${count} 个相邻节点` } : original;
  }, [highlight, topologyFlowEdges, nodeNames]);
  const layoutKey = useMemo(() => [
    resetVersion, portrait,
    topology.nodes.map((node) => node.id).sort().join(","),
    topologyDisplayEdges.map((edge) => edge.id).sort().join(","),
  ].join(":"), [resetVersion, portrait, topology.nodes, topologyDisplayEdges]);

  // React Flow 的键盘 Enter 只改变选中状态，不会触发 onNodeClick；在画布捕获键盘事件，
  // 让键盘用户获得与鼠标点击相同的节点详情行为。
  function handleTopologyKeyDownCapture(event: KeyboardEvent<HTMLDivElement>) {
    if (event.key !== "Enter" && event.key !== " ") return;
    const target = event.target;
    if (!(target instanceof Element) || target.closest("input, textarea, select, [contenteditable='true']")) return;
    const nodeId = target.closest(".react-flow__node")?.getAttribute("data-id");
    if (nodeId) {
      event.preventDefault();
      if (!event.repeat) openTopologyNode(Number(nodeId));
      return;
    }
    const edgeId = target.closest(".react-flow__edge")?.getAttribute("data-id");
    const edge = topologyDisplayEdges.find((item) => item.id === edgeId);
    if (edge) {
      event.preventDefault();
      if (!event.repeat) openTopologyEdge(edge);
    }
  }

  // 点击拓扑链路时选中对应配置并滚动到配置详情。
  const handleTopologyEdgeClick: EdgeMouseHandler = (_event, edge) => {
    const data = edge.data as TopologyDisplayEdge | undefined;
    if (data) openTopologyEdge(data);
  };

  return (
    <div
      ref={root}
      data-dense={topology.nodes.length > 4}
      data-many={topology.nodes.length > 12}
      data-highlight={Boolean(hint)}
      onPointerOver={(event) => { if (event.pointerType !== "touch") setHovered(featureId(event.target)); }}
      onPointerLeave={() => setHovered(null)}
      onFocusCapture={(event) => {
        // 键盘接管画布时，停留在其他节点上的指针不应遮盖新的焦点。
        const keyboard = event.target.matches(":focus-visible");
        if (keyboard) setHovered(null);
        setFocused(keyboard ? featureId(event.target) : null);
      }}
      onBlurCapture={() => setFocused(null)}
      data-compact={compact}
      onClick={(event) => {
        if (!(event.target instanceof Element)) return;
        const id = event.target.closest<HTMLElement>("[data-link-id]")?.dataset.linkId;
        if (!id) return;
        const link = topologyDisplayEdges.find((item) => item.id === id);
        if (link) openTopologyEdge(link);
      }}
      className={extraClassName ? `topologyCanvas ${extraClassName}` : "topologyCanvas"}
      onKeyDownCapture={handleTopologyKeyDownCapture}
    >
      <WorldGrid />
      <HighlightedFeatures.Provider value={related}>
        <ReactFlow
          colorMode={theme}
          nodes={topologyFlowNodes}
          edges={topologyFlowEdges}
          edgeTypes={topologyEdgeTypes}
          nodeTypes={nodeTypes}
          minZoom={0.12}
          maxZoom={2}
          zoomOnScroll={Boolean(extraClassName)}
          preventScrolling={Boolean(extraClassName)}
          zoomOnDoubleClick={false}
          panOnDrag={Boolean(extraClassName) || !portrait}
          nodeDragThreshold={4}
          selectNodesOnDrag={false}
          nodesConnectable={false}
          nodesFocusable
          edgesFocusable
          deleteKeyCode={null}
          onNodeClick={(_event, node) => openTopologyNode(Number(node.id))}
          onNodeDrag={handleTopologyNodeDrag}
          onNodeDragStop={handleTopologyNodeDragStop}
          onEdgeClick={handleTopologyEdgeClick}
        >
          <MapTools nodes={topologyFlowNodes} layoutKey={layoutKey}
            labels={labels} toggle={() => setLabels((value) => !value)} />
          <span className="mapHelp">{hint || <><Hand size={14} />拖动节点自动保存位置</>}</span>
        </ReactFlow>
      </HighlightedFeatures.Provider>
    </div>
  );
}
