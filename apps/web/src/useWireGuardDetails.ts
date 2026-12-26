import { useCallback, useEffect, useRef, useState } from "react";
import { api, apiWithRevision } from "./api";
import { formatUserError } from "./errors";
import { RequestGeneration } from "./requestGeneration";
import type { ConfigItem, ManagedLink, PeerItem } from "./types";

type Details = {
  config: ConfigItem;
  managedLink: ManagedLink | null;
  peer: PeerItem | null;
  revision: string | null;
};

/** 对话框按节点、接口和管理方式挂载一次。轮询只更新运行状态，不改变草稿的版本。 */
export function useWireGuardDetails(selected: ConfigItem) {
  const [initial] = useState(selected);
  const [details, setDetails] = useState<Details | null>(null);
  const [error, setError] = useState("");
  const requests = useRef(new RequestGeneration());

  const refreshDetails = useCallback(async () => {
    setError("");
    try {
      const data = await requests.current.latest(async (): Promise<Details> => {
        const path = `/api/wireguard/configs/${initial.id}`;
        if (initial.source === "managed-node") {
          const { data: link, revision } = await apiWithRevision<ManagedLink>(path + "/managed-link");
          if (link.local_interface.id !== initial.id || link.local_interface.node_id !== initial.node_id) {
            throw new Error("受管连接详情与所选接口不匹配");
          }
          if (!revision) throw new Error("无法核对双端配置版本，请检查主控和反向代理。");
          return { config: link.local_interface, managedLink: link, peer: null, revision };
        }
        const observing = initial.source === "imported" && !initial.managed;
        const result = observing ? null : await apiWithRevision<PeerItem | null>(path + "/peer");
        // 主控列表通常已经包含足够的信息。仅在读取期间发生修改或列表来自旧响应时补读。
        const config = !initial.revision || (result && result.revision !== initial.revision)
          ? await api<ConfigItem>(path) : initial;
        if (config.node_id !== initial.node_id || config.id !== initial.id || config.source !== initial.source ||
            config.managed !== initial.managed || !config.revision || (result && result.revision !== config.revision)) {
          throw new Error("无法核对当前接口版本，请刷新节点后重新打开。");
        }
        return { config, managedLink: null, peer: result?.data ?? null, revision: config.revision };
      });
      if (data) setDetails(data);
    } catch (error) {
      setError(formatUserError(error));
    }
  }, [initial]);

  useEffect(() => {
    void refreshDetails();
    return () => requests.current.invalidate();
  }, [refreshDetails]);

  function accept(changes: Partial<Details>, revision: string | null | undefined) {
    requests.current.invalidate();
    if (!revision) {
      setError("主控已处理请求，但没有返回配置版本。请关闭后重新核对。");
      return;
    }
    setError("");
    setDetails((current) => current && { ...current, ...changes, revision });
  }

  return {
    config: details?.config ?? initial,
    peer: details?.peer ?? null,
    managedLink: details?.managedLink ?? null,
    revision: details?.revision ?? null,
    detailsReady: Boolean(details) && !error,
    detailsError: error,
    refreshDetails,
    accept,
  };
}
