import {
  useCallback, useContext, useEffect, useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent,
} from "react";
import { Eye, EyeOff, Hand, Minus, Plus, Scan } from "lucide-react";
import {
  getNodesBounds, getViewportForBounds, Handle, Position, ReactFlow, useReactFlow, useStore,
  type EdgeTypes, type Node as FlowNode, type NodeProps, type OnNodeDrag, type Viewport,
} from "@xyflow/react";
import { MotionButton } from "./Motion";
import { HighlightedFeatures, NetworkEdge, type Highlight } from "./NetworkEdge";
import { WorldGrid } from "./artwork/WorldGrid";
import { NodeIcon } from "./NodeDirectory";
import { regionDescription } from "./regions";
import { COMPACT_HEIGHT, COMPACT_WIDTH, layoutTopology, NODE_HEIGHT, NODE_WIDTH } from "./topologyLayout";
import { endpoint, type Graph } from "./topology/graph";
import { needsGrid } from "./topology/arrange";
import { MapBar } from "./topology/Controls";
import { groupNames } from "./topology/groups";
import { ZoomGroups } from "./topology/GroupMap";
import { drawNetwork, routeNetwork, type Wire } from "./topology/lines";
import type { Explorer, ExplorerProps } from "./topology/useExplorer";
import type { TopologyNode } from "./types";

type MapNode = FlowNode<{ item: TopologyNode; degree: number; brief: boolean }>;

function NetworkNode({ id, data }: NodeProps<MapNode>) {
  const highlight = useContext(HighlightedFeatures);
  const node = data.item;
  const address = endpoint(node);
  const related = highlight?.related.has(id);
  // 简图省去装饰分隔符，窄卡片优先保留机房名称和末尾编号。
  const name = data.brief ? node.name.replace(/\s*[·•]\s*/g, "") : node.name;
  const chars = Array.from(name);
  return (
    <div className={`topologyNode${related ? " related" : ""}${highlight?.active === id ? " chosen" : ""}`}>
      <Handle id="center" type="source" position={Position.Top} className="topologyCenterHandle" isConnectable={false} />
      <Handle id="center" type="target" position={Position.Top} className="topologyCenterHandle" isConnectable={false} />
      <NodeIcon node={node} />
      <span className="nodeText">
        <strong title={node.name}>{chars.length > 4
          ? <><span>{chars.slice(0, -2).join("")}</span>{chars.slice(-2).join("")}</>
          : name}</strong>
        <small title={address}>{address}</small>
      </span>
      {data.degree >= 5 && <span className="mapDegree" data-degree={data.degree} aria-hidden="true" title={`${data.degree} 个直连节点`} />}
    </div>
  );
}

const nodeTypes = { network: NetworkNode };
const edgeTypes = { network: NetworkEdge } satisfies EdgeTypes;
const minZoom = .12;

function cameraOptions() {
  return { duration: document.documentElement.dataset.motion === "on" ? 340 : 0 };
}

function MapTools({ nodes, layoutKey, explorer, grouped, onScale }: {
  nodes: FlowNode[];
  layoutKey: string;
  explorer: Explorer;
  grouped: boolean;
  onScale: (zoom: number) => void;
}) {
  const { zoomIn, zoomOut, zoomTo, setViewport, viewportInitialized, getViewport } = useReactFlow();
  const zoom = useStore((state) => state.transform[2]);
  const width = useStore((state) => state.width);
  const height = useStore((state) => state.height);
  const lastFit = useRef("");
  const previous = useRef<Viewport | null>(null);
  const lastFocus = useRef("");
  const { focus, selectedPair, metrics, setMetrics, graph } = explorer;
  const target = focus?.locate ? focus.id : "";
  const fit = useCallback((animate = false, chosen = nodes) => {
    const padding = { top: "22px", bottom: "67px", x: "4%" } as const;
    const viewport = getViewportForBounds(getNodesBounds(chosen), width, height, minZoom,
      chosen === nodes ? 1.08 : 1.18, padding);
    if (!animate) onScale(viewport.zoom);
    void setViewport(viewport, animate ? cameraOptions() : undefined);
  }, [nodes, width, height, setViewport, onScale]);

  useLayoutEffect(() => {
    if (lastFit.current) onScale(zoom);
  }, [zoom, onScale]);
  useLayoutEffect(() => {
    const key = `${width}:${height}:${layoutKey}`;
    if (!viewportInitialized || !width || !height) return;
    const resized = lastFit.current !== key;
    if (resized) {
      lastFit.current = key;
      previous.current = null;
    }
    if (target && (target !== lastFocus.current || resized)) {
      if (!resized && !previous.current) previous.current = getViewport();
      const ends = selectedPair
        ? new Set([selectedPair.local_node_id, selectedPair.peer_node_id])
        : new Set([+target, ...graph.adjacent.get(+target)!.keys()]);
      fit(!resized, nodes.filter((node) => ends.has(+node.id)));
    } else if (resized) fit();
    else if (!focus && lastFocus.current) {
      if (previous.current) void setViewport(previous.current, cameraOptions());
      else fit(true);
      previous.current = null;
    }
    if (target || !focus) lastFocus.current = target;
  }, [fit, width, height, layoutKey, viewportInitialized, target, nodes, selectedPair, graph, focus, setViewport, getViewport]);

  return (
    <div className="mapTools nodrag nopan" aria-label="拓扑视图控制" role="group">
      <button type="button" aria-label="缩小" title="缩小" onClick={() => void zoomOut(cameraOptions())} disabled={grouped || zoom <= minZoom}><Minus size={15} /></button>
      <output aria-label="缩放比例">{Math.round(zoom * 100)}%</output>
      <button type="button" aria-label="放大" title="放大" onClick={() => void (grouped ? zoomTo(.55, cameraOptions()) : zoomIn(cameraOptions()))}
        disabled={zoom >= 2}><Plus size={15} /></button>
      <i />
      <button type="button" aria-label="适应画布" title="适应画布" onClick={() => fit(true)}><Scan size={16} /></button>
      <i />
      <button type="button" aria-pressed={metrics} aria-label="显示链路指标" disabled={grouped}
        title={metrics ? "隐藏链路指标" : "显示链路指标"} onClick={() => setMetrics(!metrics)}>
        {metrics ? <Eye size={16} /> : <EyeOff size={16} />}
      </button>
      <MotionButton />
    </div>
  );
}

// 连线在 SVG 中，指标在独立浮层中，两者共用选择和可访问操作。
function featureId(target: EventTarget | null) {
  if (!(target instanceof Element)) return null;
  const item = target.closest("[data-link-id], .react-flow__node, .react-flow__edge");
  return item?.getAttribute("data-link-id") ?? item?.getAttribute("data-id") ?? null;
}

function describe(graph: Graph, edges: Wire[], active: string | null, tunnelId?: string) {
  if (!active) return null;
  const related = new Set([active]);
  const node = graph.byId.get(Number(active));
  let hint = "";
  for (const edge of edges) {
    if (!edge.data) continue;
    const direct = edge.source === active || edge.target === active;
    const exact = (edge.id === active || edge.data.pairId === active)
      && (!tunnelId || edge.data.tunnelId === tunnelId);
    if (!direct && !exact) continue;
    related.add(edge.id).add(edge.source).add(edge.target);
    if (exact) hint = edge.data.caption;
  }
  if (node) hint = `${node.name} · ${endpoint(node)} · ${graph.adjacent.get(node.id)!.size} 个直连节点`;
  const highlight: Highlight = { active, related };
  return hint ? { highlight, hint } : null;
}

type CanvasProps = ExplorerProps & {
  resetVersion: number;
  theme: "dark" | "light";
  fullscreen: boolean;
  topologyDraftPositions: Record<number, { x: number; y: number }>;
  handleTopologyNodeDrag: OnNodeDrag;
  handleTopologyNodeDragStop: OnNodeDrag;
};

export default function TopologyCanvas(props: CanvasProps) {
  const { explorer, resetVersion, theme, fullscreen, topologyDraftPositions, openTopologyNode, openTopologyEdge,
    handleTopologyNodeDrag, handleTopologyNodeDragStop } = props;
  const { graph, focus, selectedTunnel, metrics } = explorer;
  const root = useRef<HTMLDivElement>(null);
  const [portrait, setPortrait] = useState(() => window.innerWidth < 630);
  const [hovered, setHovered] = useState<string | null>(null);
  const [focused, setFocused] = useState<string | null>(null);
  const [zoom, setZoom] = useState<number | null>(null);
  const [expanded, setExpanded] = useState(false);
  const compact = portrait && graph.nodes.length > 2;
  const grouped = zoom !== null && zoom < .5 && !focus && !expanded && graph.nodes.length > 2;
  const brief = zoom !== null && zoom < .8;
  const split = zoom !== null && zoom > 1.2;
  const onScale = useCallback((value: number) => {
    const percent = Math.round(value * 100);
    if (percent >= 50) setExpanded(false);
    root.current?.style.setProperty("--map-zoom", String(value));
    root.current?.style.setProperty("--label-scale", String(Math.max(1, 1 / value)));
    // 缩放期间仅在跨越显示档位时重排标签，平移完全不触发图计算。
    setZoom(percent > 120 ? 1.3 : Math.floor(percent / 10) / 10);
  }, []);
  useLayoutEffect(() => {
    const element = root.current!;
    const measure = () => setPortrait(element.clientWidth < 630);
    measure();
    const observer = new ResizeObserver(measure);
    const visibility = new IntersectionObserver(([entry]) => {
      element.toggleAttribute("data-offscreen", !entry.isIntersecting);
    });
    observer.observe(element);
    visibility.observe(element);
    return () => { observer.disconnect(); visibility.disconnect(); };
  }, []);

  const layoutKey = `${resetVersion}:${portrait}:${graph.structure}`;
  const pins = graph.nodes.map((node) => `${node.topology_x},${node.topology_y}`).join(";");
  // 新监测样本不改变几何结构。保留一次排布的结果，拖动时仅替换草稿坐标。
  const positions = useMemo(() => layoutTopology(graph.nodes, graph.pairs, portrait), [layoutKey, pins]);
  const nodes = useMemo<MapNode[]>(() => graph.nodes.map((node) => {
    const degree = graph.adjacent.get(node.id)!.size;
    return {
      id: String(node.id), type: "network", position: topologyDraftPositions[node.id] ?? positions[node.id],
      data: { item: node, degree, brief },
      width: compact ? COMPACT_WIDTH : NODE_WIDTH, height: compact ? COMPACT_HEIGHT : NODE_HEIGHT,
      ariaLabel: `${node.name} ${endpoint(node)}，${node.status === "online" ? "在线" : "未在线"}，${regionDescription(node)}，${degree} 个直连节点。空格锁定，Enter 打开详情。`,
      ariaRole: "button", draggable: true,
      className: node.status === "online" ? "topologyFlowNode online" : "topologyFlowNode",
    };
  }), [graph.nodes, positions, topologyDraftPositions, compact, brief]);
  const routesKey = split ? JSON.stringify(graph.pairs.map((pair) => pair.links.map((link) => link.id).sort())) : "";
  // 大图默认可能直接进分组，等待首次适配完成后再决定是否需要逐条规划路径。
  const visible = zoom !== null && !grouped;
  // 大图的多条半透明背景线叠在同一通道上仍会变成实线。锁定时只画该节点或节点对的连线。
  const isolate = needsGrid(nodes.length, graph.pairs.length) ? focus?.id : undefined;
  const geometry = useMemo(() => visible ? routeNetwork(nodes, graph.pairs, split, isolate) : null,
    [positions, topologyDraftPositions, routesKey, split, visible, isolate]);
  const edges = useMemo(() => geometry && zoom !== null ? drawNetwork(graph, geometry, zoom, compact, metrics, selectedTunnel) : [],
    [graph, geometry, zoom, compact, metrics, selectedTunnel]);
  const active = focus?.id ?? hovered ?? focused;
  const display = useMemo(() => describe(graph, edges, active, focus?.tunnelId), [graph, edges, active, focus?.tunnelId]);
  function clear() {
    setHovered(null);
    setFocused(null);
    if (focus) explorer.show("all");
  }
  function selectNode(id: string) {
    if (!graph.adjacent.get(+id)?.size) openTopologyNode(+id);
    else if (focus?.id === id) clear();
    else explorer.lock(+id);
  }
  function selectWire(id: string, lock = false) {
    const data = edges.find((edge) => edge.id === id)?.data;
    if (!data) return;
    const pair = graph.byPair.get(data.pairId)!;
    const selected = data.tunnelId && graph.byLink.get(data.tunnelId);
    if (lock) explorer.trace(pair, data.tunnelId);
    else openTopologyEdge(selected ? { ...pair, links: [selected.link], link_count: 1 } : pair);
  }
  function handleKeys(event: KeyboardEvent<HTMLDivElement>) {
    if (event.key !== "Enter" && event.key !== " ") return;
    const id = featureId(event.target);
    if (!id) return;
    event.preventDefault();
    event.stopPropagation();
    if (event.repeat) return;
    if (graph.byId.has(+id)) {
      if (event.key === "Enter") openTopologyNode(+id);
      else selectNode(id);
    } else selectWire(id, event.key === " ");
  }
  useEffect(() => {
    if (focus || grouped) { setHovered(null); setFocused(null); }
  }, [focus, grouped]);

  return (
    <div ref={root} className={`topologyCanvas${fullscreen ? " topologyCanvasFullscreen" : ""}`}
      data-dense={graph.nodes.length > 4} data-many={graph.nodes.length > 12} data-highlight={!!display}
      data-compact={compact} data-scale={grouped ? "groups" : brief ? "brief" : split ? "detail" : "normal"}>
      <MapBar {...props} grouped={grouped} reveal={() => setExpanded(true)} />
      <div className="topologyPlane"
        onPointerOver={(event) => { if (!focus && event.pointerType !== "touch") setHovered(featureId(event.target)); }}
        onPointerLeave={() => setHovered(null)}
        onFocusCapture={(event) => {
          const keyboard = event.target.matches(":focus-visible");
          if (keyboard) setHovered(null);
          setFocused(keyboard && !focus ? featureId(event.target) : null);
        }}
        onBlurCapture={() => setFocused(null)}
        onClick={(event) => {
          if (!(event.target instanceof Element)) return;
          const id = event.target.closest<HTMLElement>("[data-link-id]")?.dataset.linkId;
          if (id) selectWire(id);
        }}
        onKeyDownCapture={handleKeys}>
        <WorldGrid />
        <HighlightedFeatures.Provider value={display?.highlight ?? null}>
          <ReactFlow
            colorMode={theme} nodes={nodes} edges={edges} edgeTypes={edgeTypes} nodeTypes={nodeTypes}
            minZoom={minZoom} maxZoom={2} zoomOnScroll={fullscreen} preventScrolling={fullscreen}
            zoomOnDoubleClick={false} panOnDrag={fullscreen || !portrait} nodeDragThreshold={4}
            selectNodesOnDrag={false} nodesConnectable={false} nodesFocusable={!grouped} edgesFocusable
            deleteKeyCode={null} selectionKeyCode={null} multiSelectionKeyCode={null}
            onNodeClick={(_, node) => selectNode(node.id)}
            onNodeDrag={handleTopologyNodeDrag} onNodeDragStop={handleTopologyNodeDragStop}
            onEdgeClick={(_, edge) => selectWire(edge.id)} onPaneClick={clear}
          >
            <MapTools nodes={nodes} layoutKey={layoutKey} explorer={explorer} grouped={grouped} onScale={onScale} />
            <span className="mapHelp">
              {display?.hint || (grouped ? groupNames[explorer.groupBy] + "聚合" : <><Hand size={14} />单击锁定直连 · 拖动保存位置</>)}
            </span>
          </ReactFlow>
        </HighlightedFeatures.Provider>
        {grouped && <ZoomGroups explorer={explorer} />}
      </div>
    </div>
  );
}
