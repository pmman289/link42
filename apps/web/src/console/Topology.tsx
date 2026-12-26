import { lazy, useMemo, useState } from "react";
import type { OnNodeDrag } from "@xyflow/react";
import { GitBranch, RefreshCw, X } from "lucide-react";
import { api, authRequests } from "../api";
import { AsyncPanel } from "../AsyncPanel";
import { LatestWrites } from "../latestWrites";
import { TopologyLegend } from "../NetworkOverview";
import type { NodeItem, TopologyDisplayEdge, TopologyResponse } from "../types";
import type { Position } from "../topologyLayout";
import { useNetwork } from "./useNetwork";
import { useNotify, useOperations } from "./useOperations";

const TopologyCanvas = lazy(() => import("../TopologyCanvas"));

/** 仅本地草稿参与拖动预览。同一节点顺序保存，还原前先等待已发出的写入。 */
export function useTopologyEditor() {
  const { directory, graph, topology } = useNetwork();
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
      setResetVersion((n) => n + 1);
      close();
      notify("success", "拓扑位置已还原为自动布局。");
    });
  }

  return {
    busy, reset,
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
  fullscreen?: { close: () => void; reset: () => void };
};

export function Topology({ layout, fullscreen, theme, openTopologyNode, openTopologyEdge }: Props) {
  const { topology } = useNetwork();
  const canvas = topology.nodes.length ? (
    <AsyncPanel name="网络拓扑">
      <TopologyCanvas {...layout.canvas} topology={topology} theme={theme}
        extraClassName={fullscreen ? "topologyCanvasFullscreen" : ""}
        openTopologyNode={openTopologyNode} openTopologyEdge={openTopologyEdge} />
    </AsyncPanel>
  ) : <div className="empty">创建节点和受管连接后会显示拓扑。</div>;
  if (!fullscreen) return canvas;
  return (
    <div className="modalBackdrop topologyFullscreenBackdrop" role="presentation">
      <section className="modalPanel topologyFullscreenModal" role="dialog" aria-modal="true" aria-labelledby="topology-fullscreen-title">
        <header className="modalHeader topologyFullscreenHeader">
          <div>
            <h2 id="topology-fullscreen-title"><GitBranch size={18} />拓扑图</h2>
            <p className="muted">{topology.nodes.length} 个节点 / {topology.edges.length} 条链路，拖动节点可保存位置。</p>
          </div>
          <TopologyLegend />
          <div className="topologyToolbar">
            <button className="secondary" type="button" disabled={!layout.canReset} onClick={fullscreen.reset}>
              <RefreshCw size={16} />{layout.busy ? "还原中" : "还原拓扑"}
            </button>
            <button data-close-dialog aria-label="关闭" type="button" className="iconButton" onClick={fullscreen.close}>
              <X size={18} />
            </button>
          </div>
        </header>
        {canvas}
      </section>
    </div>
  );
}
