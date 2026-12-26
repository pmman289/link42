import { createContext, useContext, useEffect, useMemo, useRef } from "react";
import { LatestWrites } from "../latestWrites";
import { nodeSupportsWgQuickImport } from "../nodePlatform";
import type { ConfigItem, ConnectionItem, ImportCandidate, NodeItem, NodePluginStatus, TopologyResponse } from "../types";
import { pollWhileVisible } from "../visiblePolling";
import { useResource } from "./useResource";

export const refreshInterval = 5000;
const emptyTopology: TopologyResponse = { nodes: [], edges: [] };
const emptyNodes: NodeItem[] = [];

// 节点位置、运行状态没有变化时保留引用，避免重建画布与其焦点。
function stable<T>(last: T, next: T) {
  return JSON.stringify(last) === JSON.stringify(next) ? last : next;
}

function mergeTopology(last: TopologyResponse, next: TopologyResponse) {
  const nodes = stable(last.nodes, next.nodes);
  const edges = stable(last.edges, next.edges);
  return nodes === last.nodes && edges === last.edges ? last : { nodes, edges };
}

type Scope = {
  nodeId: number | null;
  includeTopology: boolean;
  workspace: boolean;
  wireguard: boolean;
};

/** 概览常驻。只有进入节点时读取插件和导入候选，只有打开 WireGuard 表单时读取完整配置。 */
export function useNetworkData(scope: Scope) {
  const directory = useResource<NodeItem[]>("/api/nodes", stable);
  const graph = useResource<TopologyResponse>(scope.includeTopology ? "/api/topology" : null, mergeTopology);
  const nodes = directory.data ?? emptyNodes;
  const node = nodes.find((item) => item.id === scope.nodeId);
  const base = node && "/api/nodes/" + node.id;
  const connections = useResource<ConnectionItem[]>(base ? base + "/connections" : null, stable);
  const configs = useResource<ConfigItem[]>(base && scope.wireguard ? base + "/wireguard/configs" : null, stable);
  const candidates = useResource<ImportCandidate[]>(base && scope.workspace && nodeSupportsWgQuickImport(node ?? null)
    ? base + "/wireguard/import-candidates" : null);
  const plugins = useResource<NodePluginStatus[]>(base && scope.workspace ? base + "/plugins" : null);
  const portWrites = useMemo(() => new LatestWrites<string>(), []);
  useEffect(() => () => portWrites.clear(), [portWrites]);

  const capabilityKey = JSON.stringify([node?.agent_version, node?.agent_capabilities, node?.status]);
  const lastCapabilities = useRef({ base, capabilityKey });
  useEffect(() => {
    const previous = lastCapabilities.current;
    if (base && previous.base === base && previous.capabilityKey !== capabilityKey) void plugins.refresh(true);
    lastCapabilities.current = { base, capabilityKey };
  }, [base, capabilityKey, plugins.refresh]);

  const { refresh: syncNodes } = directory;
  const { refresh: syncTopology } = graph;
  const { refresh: syncConnections } = connections;
  const { refresh: syncConfigs } = configs;
  useEffect(() => pollWhileVisible(() => {
    void syncNodes();
    void syncTopology();
    void syncConnections();
    void syncConfigs();
  }, refreshInterval), [syncNodes, syncTopology, syncConnections, syncConfigs]);

  async function refresh() {
    await Promise.all([directory, graph, connections, configs, candidates, plugins].map((item) => item.refresh(true)));
  }

  function refreshLinks() {
    void connections.refresh(true);
    void graph.refresh(true);
  }

  function saveNode(updated: NodeItem) {
    directory.patch((items) => items.some((item) => item.id === updated.id)
      ? items.map((item) => item.id === updated.id ? updated : item) : [...items, updated]);
    void graph.refresh(true);
  }

  function saveConfig(updated: ConfigItem) {
    configs.patch((items) => [...items.filter((item) => item.id !== updated.id), updated].sort((a, b) => a.id - b.id));
    if (!configs.data) void configs.refresh(true);
    refreshLinks();
  }

  function saveGre(updated: ConnectionItem) {
    connections.patch((items) => items.some((item) => item.connection_ref === updated.connection_ref)
      ? items.map((item) => item.connection_ref === updated.connection_ref ? updated : item) : [...items, updated]);
    refreshLinks();
  }

  const lastSync = scope.includeTopology
    ? directory.updatedAt && graph.updatedAt
      ? new Date(Math.min(directory.updatedAt.valueOf(), graph.updatedAt.valueOf())) : null
    : directory.updatedAt ?? null;
  return {
    directory, graph, nodes, node, connections, configs, candidates, plugins, portWrites,
    topology: graph.data ?? emptyTopology,
    lastSync, syncFailed: !!(directory.error || graph.error || connections.error || configs.error),
    refresh, refreshLinks, saveNode, saveConfig, saveGre,
  };
}

export type NetworkData = ReturnType<typeof useNetworkData>;
export const NetworkContext = createContext<NetworkData | null>(null);
export function useNetwork() {
  const data = useContext(NetworkContext);
  if (!data) throw new Error("未初始化网络工作区");
  return data;
}
