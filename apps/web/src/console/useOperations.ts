import { createContext, useCallback, useContext, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { formatUserError } from "../errors";
import { RequestGeneration, StaleRequestError } from "../requestGeneration";
import type { Notify, Toast } from "../types";

export const NoticeContext = createContext<Notify | null>(null);

export function useNotify() {
  const notify = useContext(NoticeContext);
  if (!notify) throw new Error("未初始化控制台通知");
  return notify;
}

/** 保留最近三条不同通知。切换会话一并移除消息和关联的定时器。 */
export function useNotices() {
  const [items, setItems] = useState<Toast[]>([]);
  const timers = useRef(new Map<number, number>());
  const sequence = useRef(0);
  const dismiss = useCallback((id: number) => {
    window.clearTimeout(timers.current.get(id));
    timers.current.delete(id);
    setItems((current) => current.filter((item) => item.id !== id));
  }, []);
  const notify = useCallback<Notify>((type, text) => {
    if (!text) return;
    const id = ++sequence.current;
    setItems((current) => [...current.filter((item) => item.type !== type || item.text !== text).slice(-2), { id, type, text }]);
    timers.current.set(id, window.setTimeout(() => dismiss(id), type === "error" ? 6500 : 4000));
  }, [dismiss]);
  const cancelTimers = useCallback(() => {
    timers.current.forEach((timer) => window.clearTimeout(timer));
    timers.current.clear();
  }, []);
  useEffect(() => cancelTimers, [cancelTimers]);
  const clear = useCallback(() => {
    cancelTimers();
    setItems([]);
  }, [cancelTimers]);
  return { notify, clear, dismiss, items };
}

/** 每个弹窗拥有独立的互斥写入和生命周期。台账等独立条目可按键并行。 */
export function useOperations<Key extends string = string>(parallel = false) {
  const notify = useNotify();
  const lifetime = useMemo(() => new RequestGeneration(), []);
  const pending = useRef(new Set<Key>());
  const [active, setActive] = useState<ReadonlySet<Key>>(new Set());
  useLayoutEffect(() => () => lifetime.invalidate(), [lifetime]);

  // 会话过期时操作组件仍然挂载。换一组锁，使旧请求的 finally 不能解锁新的同名操作。
  const reset = useCallback(() => {
    lifetime.invalidate();
    pending.current = new Set();
    setActive(new Set());
  }, [lifetime]);

  const run = useCallback(async (key: Key | undefined, operation: () => Promise<void>) => {
    const keys = pending.current;
    if (key && (keys.has(key) || (!parallel && keys.size))) return;
    if (key) {
      keys.add(key);
      setActive(new Set(keys));
    }
    try {
      await lifetime.run(operation);
    } catch (error) {
      if (!(error instanceof StaleRequestError)) notify("error", formatUserError(error));
    } finally {
      if (key && keys === pending.current) {
        keys.delete(key);
        setActive(new Set(keys));
      }
    }
  }, [lifetime, notify, parallel]);
  return { run, pending: (key: Key) => active.has(key), busy: active.size > 0, lifetime, reset };
}
