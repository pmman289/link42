import { useEffect, useMemo, useState } from "react";
import { preferRegionGrouping } from "../regions";
import type { TopologyDisplayEdge, TopologyResponse } from "../types";
import { buildGraph, type Relationship } from "./graph";
import { readLabels, type GroupBy, type NodeLabels } from "./groups";

export type Mode = "all" | "direct" | "groups" | "matrix" | "issues";
type Focus = { id: string; tunnelId?: string; locate: boolean };

/** 普通画布与全屏共用用户的选择。只记 ID，监测刷新后总是使用最新的对象。 */
export function useExplorer(topology: TopologyResponse, username: string) {
  const data = useMemo(() => buildGraph(topology), [topology]);
  // 节点目录与连接关系均未变时，测量结果和键盘焦点不受监测刷新影响。
  const orderedNodes = useMemo(() => data.nodes, [topology.nodes, data.structure]);
  const graph = useMemo(() => ({ ...data, nodes: orderedNodes }), [data, orderedNodes]);
  const [mode, setMode] = useState<Mode>("all");
  const [picked, setPicked] = useState<Focus | null>(null);
  const [visited, setVisited] = useState<number[]>([]);
  const [chosenGrouping, setGroupBy] = useState<GroupBy | null>(null);
  const groupBy = useMemo<GroupBy>(() => chosenGrouping
    ?? (preferRegionGrouping(orderedNodes) ? "region" : "network"), [chosenGrouping, orderedNodes]);
  const [groupKey, setGroupKey] = useState("");
  const [metrics, setMetrics] = useState(true);
  const [geographic, setGeographic] = useState(true);
  const storage = "link42.topology.groups.v1." + username;
  const [labels, setLabels] = useState(() => readLabels(storage));
  const [transient, setTransient] = useState(false);

  useEffect(() => {
    setLabels(readLabels(storage));
    setTransient(false);
  }, [storage]);

  function saveLabels(next: NodeLabels) {
    setLabels(next);
    try {
      localStorage.setItem(storage, JSON.stringify(next));
      setTransient(false);
    } catch { setTransient(true); }
  }

  const selectedNode = picked ? graph.byId.get(Number(picked.id)) : undefined;
  const selectedPair = picked ? graph.byPair.get(picked.id) : undefined;
  const selectedTunnel = picked?.tunnelId ? graph.byLink.get(picked.tunnelId) : undefined;
  const focus = selectedNode || (selectedPair && (!picked?.tunnelId || selectedTunnel?.pairId === picked.id))
    ? picked : null;
  useEffect(() => {
    if (picked && !focus) setPicked(null);
    setVisited((current) => current.every((id) => graph.byId.has(id))
      ? current : current.filter((id) => graph.byId.has(id)));
  }, [picked, focus, graph.byId]);

  const anchor = graph.byId.get(visited[visited.length - 1]) ?? graph.nodes[0];
  function show(next: Mode) {
    setMode(next);
    setPicked(null);
  }
  function direct(id: number) {
    setVisited((current) => {
      const last = current[current.length - 1];
      if (last === id) return current;
      const previous = !current.length && mode === "direct" ? [anchor.id] : current;
      return [...previous.slice(-31), id];
    });
    show("direct");
  }
  function lock(id: number, locate = false) {
    setMode("all");
    setPicked({ id: String(id), locate });
    setVisited([id]);
  }
  function trace(pair: Relationship, tunnelId?: string) {
    setMode("all");
    setVisited([pair.local_node_id]);
    setPicked({ id: pair.id, tunnelId, locate: true });
  }
  function group(key: string, by?: GroupBy) {
    // 浏览组内成员不固定分组方式。只有切换下拉选项才覆盖随节点地域变化的默认值。
    if (by) setGroupBy(by);
    setGroupKey(key);
    show("groups");
  }
  return {
    graph, mode, show, focus, lock, trace, direct, anchor, group, groupBy, groupKey,
    labels, saveLabels, transient, metrics, setMetrics, geographic, setGeographic,
    selectedNode, selectedPair: focus ? selectedPair : undefined, selectedTunnel: focus ? selectedTunnel : undefined,
    back: visited.length > 1 ? () => setVisited((current) => current.slice(0, -1)) : undefined,
  };
}

export type Explorer = ReturnType<typeof useExplorer>;
export type ExplorerProps = {
  explorer: Explorer;
  openTopologyNode: (id: number) => void;
  openTopologyEdge: (edge: TopologyDisplayEdge) => void;
};
