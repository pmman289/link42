import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import type { NetworkView } from "../networkOverview";

export type Route = { view: NetworkView; nodeId: number | null };

export function readRoute(hash: string): Route {
  const anchor = hash.replace(/^#\/?/, "");
  if (anchor === "tasks" || anchor === "links" || anchor === "nodes") return { view: anchor, nodeId: null };
  const match = /^nodes\/([1-9]\d*)$/.exec(anchor);
  if (match && Number.isSafeInteger(Number(match[1]))) return { view: "nodes", nodeId: Number(match[1]) };
  return { view: "overview", nodeId: null };
}

export function routeAnchor(route: Route) {
  return route.view === "nodes" && route.nodeId ? "#nodes/" + route.nodeId : "#" + route.view;
}

// 历史记录仅包含位置编号。新链接可直达工作区，刷新当前控制台沿用返回概览的习惯。
function startRoute() {
  const entry = performance.getEntriesByType("navigation")[0] as PerformanceNavigationTiming | undefined;
  return readRoute(entry?.type === "reload" && history.state?.link42 ? "" : location.hash);
}

function writeRoute(route: Route, replace: boolean) {
  const position = Number(history.state?.link42?.position) || 0;
  const state = { link42: { position: replace ? position : position + 1 } };
  const path = location.pathname + location.search + routeAnchor(route);
  if (replace) history.replaceState(state, "", path);
  else history.pushState(state, "", path);
}

export function useNavigation() {
  const [route, setRoute] = useState(startRoute);
  const position = useRef(0);
  useLayoutEffect(() => {
    writeRoute(route, true);
    position.current = history.state.link42.position;
  }, [route]);

  const navigate = useCallback((view: NetworkView, nodeId: number | null = null, replace = false) => {
    const next = { view, nodeId: view === "nodes" ? nodeId : null };
    if (!replace && location.hash === routeAnchor(next)) return;
    writeRoute(next, replace);
    setRoute(next);
  }, []);

  useEffect(() => {
    let restoring = false;
    function follow() {
      if (location.hash === routeAnchor(route)) {
        restoring = false;
        return;
      }
      // 同一次历史跳转会先后触发 popstate 和 hashchange，只消费一次关闭操作。
      if (restoring) return;
      // 弹窗先按 Escape 的语义关闭，确保未保存草稿和写入中的禁用逻辑都生效。
      const dialogs = document.querySelectorAll<HTMLElement>(".modalPanel[role=dialog]");
      const top = dialogs[dialogs.length - 1];
      if (top) {
        const previous = history.state?.link42?.position;
        if (Number.isSafeInteger(previous) && position.current !== previous) {
          restoring = true;
          history.go(position.current - previous);
        }
        else writeRoute(route, true);
        if (!top.inert) top.querySelector<HTMLButtonElement>("button[data-close-dialog]")?.click();
        return;
      }
      setRoute(readRoute(location.hash));
    }
    window.addEventListener("popstate", follow);
    window.addEventListener("hashchange", follow);
    return () => {
      window.removeEventListener("popstate", follow);
      window.removeEventListener("hashchange", follow);
    };
  }, [route]);
  return { route, navigate };
}
