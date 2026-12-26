import { useEffect, useMemo, useSyncExternalStore } from "react";
import { Resource } from "./resource";

/** 资源所有权由路径确定，切换节点时第一帧就不再使用旧节点的数据。 */
export function useResource<T>(path: string | null, merge?: (current: T, incoming: T) => T) {
  const resource = useMemo(() => new Resource(path, merge), [path, merge]);
  const state = useSyncExternalStore(resource.subscribe, resource.snapshot);
  useEffect(() => {
    void resource.refresh();
    return resource.cancel;
  }, [resource]);
  return { ...state, refresh: resource.refresh, accept: resource.accept, patch: resource.patch };
}
