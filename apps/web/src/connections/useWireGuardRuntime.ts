import { useEffect } from "react";
import { api } from "../api";
import { connectionState } from "../connectionState";
import { refreshInterval, useNetwork } from "../console/useNetwork";
import { useNotify } from "../console/useOperations";
import { formatUserError } from "../errors";
import { isNodeSelectable } from "../networkOverview";
import { StaleRequestError } from "../requestGeneration";
import type { ConfigItem, ManagedLink, NodeItem } from "../types";
import { pollWhileVisible } from "../visiblePolling";

export function useWireGuardRuntime(node: NodeItem, config: ConfigItem, link: ManagedLink | null) {
  const { connections, nodes } = useNetwork();
  const notify = useNotify();
  const localOnline = isNodeSelectable(node);
  const path = "/api/wireguard/configs/" + config.id;
  const managed = config.source === "managed-node";
  const connection = managed ? connections.data?.find((item) =>
    item.protocol_type === "wireguard" && item.id === config.id) : null;
  const peer = connection?.endpoints.find((item) => item.role === "peer") ?? link?.peer_interface;
  const peerNode = nodes.find((item) => item.id === peer?.node_id);
  const peerStatus = managed ? peer?.runtime_status ?? "unknown" : null;
  const status = connectionState([config.runtime_status, ...(peerStatus ? [peerStatus] : [])]);
  const online = localOnline && (!managed || !!(peerNode && isNodeSelectable(peerNode)));

  useEffect(() => {
    if (!localOnline) return;
    const controller = new AbortController();
    let inFlight = false;
    let failed = false;
    // Agent 只收到一次刷新任务，由网络数据源读取后续结果。
    const stop = pollWhileVisible(async () => {
      if (inFlight) return;
      inFlight = true;
      try {
        await api(path + "/refresh-status", { method: "POST", signal: controller.signal });
        failed = false;
      } catch (error) {
        if (!failed && !(error instanceof StaleRequestError)) notify("error", formatUserError(error));
        failed = true;
      } finally {
        inFlight = false;
      }
    }, refreshInterval, true);
    return () => {
      stop();
      controller.abort();
    };
  }, [path, localOnline, notify]);

  return { path, localOnline, online, managed, peerNode, peerStatus, status };
}
