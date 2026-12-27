import { lazy, useEffect, useMemo, useRef, useState } from "react";
import type { OnNodeDrag } from "@xyflow/react";
import { Expand, Grid3X3, Layers3, Network, Radar, RotateCcw, TriangleAlert, Waypoints, X } from "lucide-react";
import { api, authRequests } from "../api";
import { AsyncPanel } from "../AsyncPanel";
import { LatestWrites } from "../latestWrites";
import { useExplorer } from "../topology/useExplorer";
import type { NodeItem, TopologyDisplayEdge, TopologyResponse } from "../types";
import type { Position } from "../topologyLayout";
import { DialogBackdrop } from "./dialogPresence";
import { useNetwork } from "./useNetwork";
import { useNotify, useOperations } from "./useOperations";

const TopologyCanvas = lazy(() => import("../TopologyCanvas"));
const TopologyPanels = lazy(() => import("../topology/Panels"));
const modes = [
  ["all", "全网", Network], ["direct", "直连", Radar], ["groups", "分组", Layers3],
  ["matrix", "矩阵", Grid3X3], ["issues", "异常", TriangleAlert],
] as const;

/** 仅本地草稿参与拖动预览。同一节点顺序保存，还原前先等待已发出的写入。 */
export function useTopologyEditor(username: string) {
  const { directory, graph, topology } = useNetwork();
  const explorer = useExplorer(topology, username);
  const notify = useNotify();
  const { run, busy } = useOperations<"reset">();
  const writes = useMemo(() => new LatestWrites(), []);
  const [drafts, setDrafts] = useState<Record<number, Position>>({});
  const [resetVersion, setResetVersion] = useState(0);

  const drag: OnNodeDrag = (_, node) => {
    if (!busy) setDrafts((current) => ({ ...current, [node.id]: { ...node.position } }));
  };
  const drop: OnNodeDrag = (_, node) => {
    if (busy) return;
    const id = Number(node.id);
    const position = { ...node.position };
    const currentSession = authRequests.capture();
    setDrafts((current) => ({ ...current, [id]: position }));
    void run(undefined, async () => {
      try {
        await writes.save(id, async () => {
          currentSession();
          const saved = await api<NodeItem>(`/api/nodes/${id}/topology-position`, {
            method: "PATCH", body: JSON.stringify({ ...position, locked: true }),
          });
          const { topology_x, topology_y, topology_locked } = saved;
          const coordinates = { topology_x, topology_y, topology_locked };
          graph.patch((value) => ({
            ...value, nodes: value.nodes.map((item) => item.id === id ? { ...item, ...coordinates } : item),
          }));
          directory.patch((items) => items.map((item) => item.id === id ? { ...item, ...coordinates } : item));
        });
      } finally {
        setDrafts((current) => {
          if (current[id] !== position) return current;
          const next = { ...current };
          delete next[id];
          return next;
        });
      }
    });
  };

  function reset(close: () => void) {
    const currentSession = authRequests.capture();
    void run("reset", async () => {
      await writes.flush();
      currentSession();
      graph.accept(await api<TopologyResponse>("/api/topology/layout/reset", { method: "POST" }));
      directory.patch((items) => items.map((item) => ({
        ...item, topology_x: null, topology_y: null, topology_locked: false,
      })));
      setDrafts({});
      explorer.show("all");
      setResetVersion((n) => n + 1);
      close();
      notify("success", "拓扑位置已还原为自动布局。");
    });
  }

  return {
    busy, reset, explorer,
    canReset: !busy && (Object.keys(drafts).length > 0 ||
      topology.nodes.some((item) => item.topology_locked || item.topology_x !== null || item.topology_y !== null)),
    canvas: { topologyDraftPositions: drafts, resetVersion, handleTopologyNodeDrag: drag, handleTopologyNodeDragStop: drop },
  };
}

type Props = {
  theme: "dark" | "light";
  layout: ReturnType<typeof useTopologyEditor>;
  openTopologyNode: (nodeId: number) => void;
  openTopologyEdge: (edge: TopologyDisplayEdge) => void;
  fullscreen?: boolean;
  expand: (value: boolean) => void;
  onReset: () => void;
};

export function Topology({ layout, fullscreen, expand, onReset, theme, openTopologyNode, openTopologyEdge }: Props) {
  const { topology } = useNetwork();
  const { explorer } = layout;
  const { graph, mode, focus, show } = explorer;
  const header = useRef<HTMLElement>(null);
  const shared = { explorer, openTopologyNode, openTopologyEdge };

  // 全屏和独立对话框可以叠放。只有最上层的拓扑能接管 Esc，先取消聚焦，再退出全屏。
  useEffect(() => {
    if (mode === "all" && !focus) return;
    function escape(event: KeyboardEvent) {
      if (event.key !== "Escape" || event.defaultPrevented || event.isComposing || !header.current ||
          header.current.closest("[inert]") || (event.target instanceof Element &&
            event.target.closest("input, textarea, [contenteditable=true], .groupLabelEditor"))) return;
      event.preventDefault();
      event.stopPropagation();
      show("all");
      header.current.querySelector<HTMLButtonElement>('[data-mode="all"]')?.focus({ preventScroll: true });
    }
    document.addEventListener("keydown", escape, true);
    return () => document.removeEventListener("keydown", escape, true);
  }, [mode, focus, show]);

  const content = <>
    <header ref={header} className="cardHeader topologyHeader">
      <div className="topologyTitle">
        <h2 id={fullscreen ? "topology-fullscreen-title" : undefined}><Waypoints size={19} />网络拓扑</h2>
        <span>{graph.nodes.length} 个节点 · {topology.edges.length} 条链路</span>
      </div>
      {!!graph.nodes.length && <div className="topologyModes" role="group" aria-label="拓扑视图">
        {modes.map(([key, name, Icon]) => (
          <button key={key} data-mode={key} type="button" aria-pressed={mode === key} onClick={() => show(key)}>
            <Icon size={15} aria-hidden="true" />{name}
            {key === "issues" && graph.issues.length > 0 && <b>{graph.issues.length}</b>}
          </button>
        ))}
      </div>}
      <div className="topologyToolbar">
        {mode === "all" && <button className="toolButton" type="button" disabled={!layout.canReset} onClick={onReset}
          aria-label="还原拓扑" title={layout.canReset ? "还原自动布局" : "当前为自动布局"}>
          <RotateCcw size={16} className={layout.busy ? "spinning" : ""} />
        </button>}
        {fullscreen
          ? <button data-close-dialog aria-label="关闭" title="退出全屏" type="button" className="iconButton" onClick={() => expand(false)}><X size={19} /></button>
          : <button type="button" className="toolButton" onClick={() => expand(true)} title="全屏" aria-label="全屏"><Expand size={16} /></button>}
      </div>
    </header>
    {graph.nodes.length ? (
      <AsyncPanel name="网络拓扑">
        {mode === "all"
          ? <TopologyCanvas {...layout.canvas} {...shared} theme={theme} fullscreen={!!fullscreen} />
          : <TopologyPanels {...shared} />}
      </AsyncPanel>
    ) : <div className="empty">创建节点和受管连接后会显示拓扑。</div>}
  </>;
  if (!fullscreen) return content;
  return (
    <DialogBackdrop fullscreen>
      <section className="modalPanel topologyFullscreenModal" role="dialog" aria-modal="true" aria-labelledby="topology-fullscreen-title">
        {content}
      </section>
    </DialogBackdrop>
  );
}
