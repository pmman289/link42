import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent } from "react";
import { Eye, EyeOff, Minus, Plus, Scan } from "lucide-react";
import { layoutLabels } from "./topologyLabels";
import { NodeIcon } from "./NodeDirectory";
import { COMPACT_HEIGHT, COMPACT_WIDTH, layoutTopology, NODE_HEIGHT, NODE_WIDTH } from "./topologyLayout";
import {
  Background, EdgeLabelRenderer, getNodesBounds, getViewportForBounds, Handle, Position, ReactFlow, useReactFlow, useStore,
  type Edge as FlowEdge, type EdgeMouseHandler, type EdgeProps, type EdgeTypes,
  type Node as FlowNode, type NodeProps, type OnNodeDrag,
} from "@xyflow/react";
import { groupTopologyEdges, topologyEdgeSummary, topologyEdgeTone } from "./topologyState";
import type { TopologyDisplayEdge, TopologyNode, TopologyResponse } from "./types";

// 选择拓扑节点展示的首选地址。
function topologyNodeEndpoint(node: TopologyNode) {
  return node.topology_endpoint || node.endpoint_ips[0] || node.hostname || "未配置地址";
}

type TopologyNodePosition = {
  x: number;
  y: number;
};

function NetworkNode({ data }: NodeProps<FlowNode<{ item: TopologyNode }>>) {
  const node = data.item;
  const address = topologyNodeEndpoint(node);
  return (
    <div className="topologyNode">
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
  return { duration: window.matchMedia("(prefers-reduced-motion: reduce)").matches ? 0 : 220 };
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
    </div>
  );
}

// 渲染拓扑图使用的中心直线边，断开态用小 x 点阵叠在线上标识。
function TopologyStraightEdge({
  id,
  sourceX,
  sourceY,
  targetX,
  targetY,
  label,
  data,
  markerEnd,
  style,
}: EdgeProps) {
  const edgePath = `M ${sourceX},${sourceY} L ${targetX},${targetY}`;
  const edgeData = data as { tone?: string; disconnected?: boolean; ratio?: number; caption?: string } | undefined;
  const ratio = edgeData?.ratio ?? .5;
  const labelX = sourceX + (targetX - sourceX) * ratio;
  const labelY = sourceY + (targetY - sourceY) * ratio;
  const tone = String(edgeData?.tone || "unknown");
  const classNames = `topologyEdge ${tone}`;
  const disconnected = Boolean(edgeData?.disconnected);
  const edgeLength = Math.hypot(targetX - sourceX, targetY - sourceY);
  const breakMarkCount = disconnected && edgeLength > 0
    ? Math.min(160, Math.max(1, Math.floor(edgeLength / 11) - 1))
    : 0;
  const breakMarkOffset = breakMarkCount > 1 ? (edgeLength - (breakMarkCount - 1) * 11) / 2 : edgeLength / 2;
  const breakMarks = Array.from({ length: breakMarkCount }, (_, index) => {
    const distance = breakMarkOffset + index * 11;
    const ratio = distance / edgeLength;
    return {
      x: sourceX + (targetX - sourceX) * ratio,
      y: sourceY + (targetY - sourceY) * ratio,
    };
  });
  return (
    <>
      <g className={classNames}>
        <title>{edgeData?.caption}</title>
        <path className="react-flow__edge-path topologyEdgePath" d={edgePath} markerEnd={markerEnd} style={style} />
        <path className="react-flow__edge-interaction topologyEdgeInteraction" d={edgePath} />
        {breakMarks.map((mark, index) => (
          <g key={index} className="topologyEdgeBreakMark" transform={`translate(${mark.x} ${mark.y})`}>
            <line x1="-2.6" y1="-2.6" x2="2.6" y2="2.6" />
            <line x1="-2.6" y1="2.6" x2="2.6" y2="-2.6" />
          </g>
        ))}
      </g>
      {label ? (
        <EdgeLabelRenderer>
          <div
            className={`topologyEdgeLabel nodrag nopan ${classNames}`}
            data-link-id={id}
            title={edgeData?.caption}
            style={{
              transform: `translate(-50%, -50%) translate(${labelX}px, ${labelY}px)`,
            }}
          >
            {label}
          </div>
        </EdgeLabelRenderer>
      ) : null}
    </>
  );
}

const topologyEdgeTypes = {
  topologyStraight: TopologyStraightEdge,
} satisfies EdgeTypes;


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
  const topologyGridColor = theme === "dark" ? "#3e4d6d" : "#cfd6e8";

  useEffect(() => {
    if (!root.current) return;
    const observer = new ResizeObserver(([entry]) => setPortrait(entry.contentRect.width < 630));
    observer.observe(root.current);
    return () => observer.disconnect();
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
  const edgeDetails = useMemo(() => topologyDisplayEdges.map((edge) => {
    const tone = topologyEdgeTone(edge);
    const caption = topologyEdgeSummary(edge).replace("-- / --", tone === "inactive" ? "已停用" : "暂无数据");
    return { ...edge, tone, caption };
  }), [topologyDisplayEdges]);
  const topologyFlowEdges = useMemo<FlowEdge[]>(() => {
    const placements = labels ? layoutLabels(topologyFlowNodes, edgeDetails, compact) : undefined;
    return edgeDetails.map((edge) => {
      const { tone, caption } = edge;
      const placement = placements?.get(edge.id);
      return {
        id: edge.id,
        source: String(edge.local_node_id),
        target: String(edge.peer_node_id),
        sourceHandle: "center",
        targetHandle: "center",
        type: "topologyStraight",
        label: placement?.text,
        animated: false,
        className: `topologyEdge ${tone}`,
        ariaLabel: `${nodeNames.get(edge.local_node_id) || edge.local_node_id} 与 ${nodeNames.get(edge.peer_node_id) || edge.peer_node_id} 的连接，${caption}。按 Enter 或空格键打开连接详情。`,
        ariaRole: "button",
        data: { ...edge, ratio: placement?.ratio, disconnected: tone === "critical" },
      };
    });
  }, [topologyFlowNodes, compact, edgeDetails, nodeNames, labels]);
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
      <ReactFlow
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
        <Background color={topologyGridColor} gap={19} size={1} />
        <MapTools nodes={topologyFlowNodes} layoutKey={layoutKey}
          labels={labels} toggle={() => setLabels((value) => !value)} />
        <span className="mapHelp">拖动节点自动保存位置</span>
      </ReactFlow>
    </div>
  );
}
