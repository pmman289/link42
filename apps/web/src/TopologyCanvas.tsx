import {
  useCallback, useContext, useEffect, useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent,
} from "react";
import { Eye, EyeOff, Hand, Minus, Plus, Scan } from "lucide-react";
import {
  getNodesBounds, getViewportForBounds, Handle, Position, ReactFlow, useReactFlow, useStore, ViewportPortal,
  type EdgeTypes, type Node as FlowNode, type NodeProps, type OnNodeDrag, type Viewport,
} from "@xyflow/react";
import { MotionButton } from "./Motion";
import { HighlightedFeatures, NetworkEdge, type Highlight } from "./NetworkEdge";
import { WorldGrid } from "./artwork/WorldGrid";
import { NodeIcon } from "./NodeDirectory";
import { regionDescription, regionOptionName } from "./regions";
import { COMPACT_HEIGHT, COMPACT_WIDTH, planTopology, NODE_HEIGHT, NODE_WIDTH } from "./topologyLayout";
import { areaHeadings, labelScale } from "./topologyLabels";
import { endpoint, type Graph } from "./topology/graph";
import { needsGrid } from "./topology/arrange";
import type { GeoArea } from "./topology/geography";
import { canvasSpacing, fitPadding } from "./topology/spacing";
import { MapBar } from "./topology/Controls";
import { drawNetwork, routeNetwork, type Wire } from "./topology/lines";
import type { Explorer, ExplorerProps } from "./topology/useExplorer";
import type { TopologyNode } from "./types";

type MapNode = FlowNode<{ item: TopologyNode; degree: number; name: string }>;

function NetworkNode({ id, data }: NodeProps<MapNode>) {
  const highlight = useContext(HighlightedFeatures);
  const node = data.item;
  const address = endpoint(node);
  const related = highlight?.related.has(id);
  const { name } = data;
  const chars = Array.from(name);
  return (
    <div data-ip={address.length > 15 ? "wide" : address.length > 13 ? "long" : "normal"}
      className={`topologyNode${related ? " related" : ""}${highlight?.active === id ? " chosen" : ""}`}>
      <Handle id="center" type="source" position={Position.Top} className="topologyCenterHandle" isConnectable={false} />
      <Handle id="center" type="target" position={Position.Top} className="topologyCenterHandle" isConnectable={false} />
      <NodeIcon node={node} />
      <span className="nodeText">
        <strong title={node.name}>{chars.length > 4
          ? <><span>{chars.slice(0, -2).join("")}</span>{chars.slice(-2).join("")}</>
          : name}</strong>{" "}
        <small title={address}>{address}</small>
      </span>
      {data.degree >= 5 && <span className="mapDegree" data-degree={data.degree} aria-hidden="true" title={`${data.degree} 个直连节点`} />}
    </div>
  );
}

const nodeTypes = { network: NetworkNode };
const edgeTypes = { network: NetworkEdge } satisfies EdgeTypes;
const zoomFloor = .02;

function cameraOptions() {
  return { duration: document.documentElement.dataset.motion === "on" ? 340 : 0 };
}

function MapTools({ nodes, areas, layoutKey, explorer, onScale }: {
  nodes: FlowNode[];
  areas: GeoArea[];
  layoutKey: string;
  explorer: Explorer;
  onScale: (zoom: number) => void;
}) {
  const { zoomIn, zoomOut, setViewport, viewportInitialized, getViewport } = useReactFlow();
  const zoom = useStore((state) => state.transform[2]);
  const width = useStore((state) => state.width);
  const height = useStore((state) => state.height);
  const setMinZoom = useStore((state) => state.setMinZoom);
  const whole = useMemo(() => {
    const bounds = getNodesBounds(nodes);
    for (const area of areas) {
      const x = Math.min(bounds.x, area.x), y = Math.min(bounds.y, area.y);
      bounds.width = Math.max(bounds.x + bounds.width, area.x + area.width) - x;
      bounds.height = Math.max(bounds.y + bounds.height, area.y + area.height) - y;
      bounds.x = x;
      bounds.y = y;
    }
    return getViewportForBounds(bounds, width, height, zoomFloor, 1.08, fitPadding);
  }, [nodes, areas, width, height]);
  // 小画布和大图仍能完整适配。普通规模的图不必缩到字迹消失。
  const minZoom = Math.max(zoomFloor, Math.min(.45, whole.zoom * .9));
  useLayoutEffect(() => { setMinZoom(minZoom); }, [setMinZoom, minZoom]);
  const lastFit = useRef("");
  const previous = useRef<Viewport | null>(null);
  const lastFocus = useRef("");
  const { focus, selectedPair, metrics, setMetrics, graph } = explorer;
  const target = focus?.locate ? focus.id : "";
  const fit = useCallback((animate = false, chosen = nodes) => {
    const viewport = chosen === nodes ? whole
      : getViewportForBounds(getNodesBounds(chosen), width, height, minZoom, 1.18, fitPadding);
    if (!animate) onScale(viewport.zoom);
    void setViewport(viewport, animate ? cameraOptions() : undefined);
  }, [nodes, whole, minZoom, width, height, setViewport, onScale]);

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
      <button type="button" aria-label="缩小" title="缩小" onClick={() => void zoomOut(cameraOptions())} disabled={zoom <= minZoom + .0001}><Minus size={15} /></button>
      <output aria-label="缩放比例">{Math.round(zoom * 100)}%</output>
      <button type="button" aria-label="放大" title="放大" onClick={() => void zoomIn(cameraOptions())}
        disabled={zoom >= 2}><Plus size={15} /></button>
      <i />
      <button type="button" aria-label="适应画布" title="适应画布" onClick={() => fit(true)}><Scan size={16} /></button>
      <i />
      <button type="button" aria-pressed={metrics} aria-label="显示链路指标"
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
  const plane = useRef<HTMLDivElement>(null);
  const [size, setSize] = useState(() => ({ width: window.innerWidth, height: 0 }));
  const portrait = size.width < 630;
  const [hovered, setHovered] = useState<string | null>(null);
  const [focused, setFocused] = useState<string | null>(null);
  const [zoom, setZoom] = useState<number | null>(null);
  const compact = portrait && graph.nodes.length > 2;
  const brief = zoom !== null && zoom < .8;
  const split = zoom !== null && zoom > 1.2;
  const onScale = useCallback((value: number) => {
    const percent = Math.round(value * 100);
    root.current?.style.setProperty("--map-zoom", String(value));
    root.current?.style.setProperty("--label-scale", String(labelScale(value)));
    // 缩放期间仅在跨越显示档位时重排标签，平移完全不触发图计算。
    setZoom(percent > 120 ? 1.3 : Math.floor(percent / 5) / 20);
  }, []);
  useLayoutEffect(() => {
    const element = root.current!;
    const panel = plane.current!;
    const measure = () => {
      const width = panel.clientWidth, height = panel.clientHeight;
      if (width && height) setSize((s) => s.width === width && s.height === height ? s : { width, height });
    };
    measure();
    const observer = new ResizeObserver(measure);
    const visibility = new IntersectionObserver(([entry]) => {
      element.toggleAttribute("data-offscreen", !entry.isIntersecting);
    });
    observer.observe(panel);
    visibility.observe(element);
    return () => { observer.disconnect(); visibility.disconnect(); };
  }, []);

  const regions = useMemo(() => JSON.stringify(graph.nodes.map((node) => regionOptionName(node.region ?? ""))), [graph.nodes]);
  const layoutKey = `${resetVersion}:${portrait}:${graph.structure}:${explorer.geographic ? regions : "network"}`;
  const pins = graph.nodes.map((node) => `${node.topology_x},${node.topology_y}`).join(";");
  // 新监测样本不改变几何结构。保留一次排布的结果，拖动时仅替换草稿坐标。
  const { positions, areas: regionsOnMap, slots, canFit } = useMemo(() =>
    planTopology(graph.nodes, graph.pairs, portrait, explorer.geographic), [layoutKey, pins, regions]);
  const card = useMemo(() => ({
    width: compact ? COMPACT_WIDTH : NODE_WIDTH, height: compact ? COMPACT_HEIGHT : NODE_HEIGHT,
  }), [compact]);
  const spacing = useMemo(() => canvasSpacing(slots, size, card), [slots, size, card]);
  // 卡片有固定尺寸。显式提供中心端口，避免调整画布时等下一帧测量才重新挂载连线。
  const handles = useMemo<MapNode["handles"]>(() =>
    (["source", "target"] as const).map((type) => ({
      id: "center", type, position: Position.Top, x: (card.width - 1) / 2, y: (card.height - 1) / 2,
    })), [card]);
  const areas = useMemo(() => {
    const points = Object.values(positions);
    return regionsOnMap.flatMap((area) => spacing.area(area, points) ?? []);
  }, [regionsOnMap, positions, spacing]);
  // 概览和全屏的间距不同，保存前还原成原有的拓扑坐标。
  const drag = (handler: OnNodeDrag): OnNodeDrag => (event, node, moved) =>
    handler(event, { ...node, position: spacing.restore(node.position) }, moved);
  const nodes = useMemo<MapNode[]>(() => graph.nodes.map((node) => {
    const degree = graph.adjacent.get(node.id)!.size;
    // 紧凑卡片去掉装饰分隔符，屏幕阅读器与可见名称保持一致。
    const name = brief ? node.name.replace(/\s*[·•]\s*/g, "") || node.name : node.name;
    return {
      id: String(node.id), type: "network", position: spacing.project(topologyDraftPositions[node.id] ?? positions[node.id]),
      data: { item: node, degree, name },
      ...card, handles,
      ariaLabel: `${name} ${endpoint(node)}，${node.status === "online" ? "在线" : "未在线"}，${regionDescription(node)}，${degree} 个直连节点。空格锁定，Enter 打开详情。`,
      ariaRole: "button", draggable: true,
      className: node.status === "online" ? "topologyFlowNode online" : "topologyFlowNode",
    };
  }), [graph.nodes, positions, topologyDraftPositions, spacing, card, handles, brief]);
  const routesKey = split ? JSON.stringify(graph.pairs.map((pair) => pair.links.map((link) => link.id).sort())) : "";
  const visible = zoom !== null;
  // 大图的多条半透明背景线叠在同一通道上仍会变成实线。锁定时只画该节点或节点对的连线。
  const isolate = needsGrid(nodes.length, graph.pairs.length) ? focus?.id : undefined;
  const geometry = useMemo(() => visible ? routeNetwork(nodes, graph.pairs, split, isolate, !!areas.length) : null,
    [positions, topologyDraftPositions, spacing, routesKey, split, visible, isolate, areas]);
  const headings = useMemo(() => areaHeadings(areas, geometry?.routes ?? [], zoom ?? 1), [areas, geometry, zoom]);
  const edges = useMemo(() => geometry && zoom !== null ? drawNetwork(graph, geometry, zoom, compact, metrics, selectedTunnel, headings) : [],
    [graph, geometry, zoom, compact, metrics, selectedTunnel, headings]);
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
    if (focus) { setHovered(null); setFocused(null); }
  }, [focus]);

  return (
    <div ref={root} className={`topologyCanvas${fullscreen ? " topologyCanvasFullscreen" : ""}`}
      data-dense={graph.nodes.length > 4} data-many={graph.nodes.length > 12} data-highlight={!!display}
      data-layout={canFit && explorer.geographic ? "geo" : "network"}
      data-compact={compact} data-scale={brief ? "brief" : split ? "detail" : "normal"}>
      <MapBar {...props} canFit={canFit} />
      <div className="topologyPlane" ref={plane}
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
            minZoom={zoomFloor} maxZoom={2} zoomOnScroll={fullscreen} preventScrolling={fullscreen}
            zoomOnDoubleClick={false} panOnDrag={fullscreen || !portrait} nodeDragThreshold={4}
            selectNodesOnDrag={false} nodesConnectable={false} nodesFocusable edgesFocusable
            deleteKeyCode={null} selectionKeyCode={null} multiSelectionKeyCode={null}
            onNodeClick={(_, node) => selectNode(node.id)}
            onNodeDrag={drag(handleTopologyNodeDrag)} onNodeDragStop={drag(handleTopologyNodeDragStop)}
            onEdgeClick={(_, edge) => selectWire(edge.id)} onPaneClick={clear}
          >
            {!!areas.length && <ViewportPortal>
              {areas.map(({ x, y, width, height, name, count }, index) => (
                <div className="geoArea" key={name} data-region={name} aria-hidden="true"
                  style={{ left: x, top: y, width, height }}>
                  <span className="geoHeading" style={{ left: headings[index].left, top: headings[index].top }}>{name}<span>{count}</span></span>
                </div>
              ))}
            </ViewportPortal>}
            <MapTools nodes={nodes} areas={areas} layoutKey={`${layoutKey}:${spacing.sx}:${spacing.sy}`} explorer={explorer} onScale={onScale} />
            <span className="mapHelp">
              {display?.hint || <><Hand size={14} />单击锁定直连 · 拖动保存位置</>}
            </span>
          </ReactFlow>
        </HighlightedFeatures.Provider>
      </div>
    </div>
  );
}
