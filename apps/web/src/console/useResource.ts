import { useEffect, useMemo, useSyncExternalStore } from "react";
import { Resource } from "./resource";

/** 路径相同的接口也可能已被替换。指定版本时，切换后第一帧就丢弃旧资源。 */
export function useResource<T>(
  path: string | null, merge?: (current: T, incoming: T) => T, revision?: string | null,
) {
  const resource = useMemo(() => new Resource(path, merge, revision), [path, merge, revision]);
  const state = useSyncExternalStore(resource.subscribe, resource.snapshot);
  useEffect(() => {
    void resource.refresh();
    return resource.cancel;
  }, [resource]);
  return { ...state, refresh: resource.refresh, accept: resource.accept, patch: resource.patch };
}
