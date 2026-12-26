import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "./api";
import { formatUserError } from "./errors";
import { RequestGeneration } from "./requestGeneration";
import type { ConfigItem, ManagedLink, PeerItem } from "./types";

type Details = {
  key: string;
  managedLink: ManagedLink | null;
  peer: PeerItem | null;
};

/** 只有读取完成后才显示对应表单，区分未加载和已确认没有对端两种状态。 */
export function useWireGuardDetails(config: ConfigItem | null) {
  const [details, setDetails] = useState<Details | null>(null);
  const [error, setError] = useState("");
  const requests = useRef(new RequestGeneration());
  const id = config?.id;
  const managed = config?.source === "managed-node";
  const observable = config?.source === "imported" && !config.managed;
  const key = id && !observable ? `${id}:${managed ? "managed" : "manual"}` : "";

  const refreshDetails = useCallback(async () => {
    if (!key) return;
    setError("");
    try {
      const data = await requests.current.latest(async () => {
        const path = `/api/wireguard/configs/${id}`;
        if (managed) {
          const managedLink = await api<ManagedLink>(path + "/managed-link");
          if (managedLink.local_interface.id !== id) throw new Error("受管连接详情与所选接口不匹配");
          return { key, managedLink, peer: null };
        }
        const peer = await api<PeerItem | null>(path + "/peer");
        return { key, managedLink: null, peer };
      });
      if (data) setDetails(data);
    } catch (error) {
      setError(formatUserError(error));
    }
  }, [key, id, managed]);

  useEffect(() => {
    setDetails(null);
    setError("");
    void refreshDetails();
    return () => requests.current.invalidate();
  }, [refreshDetails]);

  function acceptPeer(peer: PeerItem | null) {
    requests.current.invalidate();
    setError("");
    setDetails({ key, peer, managedLink: null });
  }

  function acceptManagedLink(managedLink: ManagedLink) {
    if (managedLink.local_interface.id !== id) return;
    requests.current.invalidate();
    setError("");
    setDetails({ key, peer: null, managedLink });
  }

  const current = key && details?.key === key ? details : null;
  return {
    peer: current?.peer ?? null,
    managedLink: current?.managedLink ?? null,
    detailsReady: Boolean(current),
    detailsError: error,
    refreshDetails,
    acceptPeer,
    acceptManagedLink,
  };
}
