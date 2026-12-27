import { useLayoutEffect, useRef } from "react";

const focusableSelector = [
  "button:not(:disabled)", "[href]", "input:not(:disabled):not([type='hidden'])",
  "select:not(:disabled)", "textarea:not(:disabled)", "[contenteditable='true']", "[tabindex]",
].join(",");

function focusableItems(panel: HTMLElement) {
  return Array.from(panel.querySelectorAll<HTMLElement>(focusableSelector))
    .filter((item) => item.tabIndex >= 0 && !item.matches(":disabled")
      && item.getClientRects().length > 0 && getComputedStyle(item).visibility !== "hidden");
}

/** 以实际挂载的最上层弹窗为准，包括延迟加载、重试和嵌套确认框。 */
export function useModalFocus() {
  const active = useRef<HTMLElement | null>(null);
  const opener = useRef<HTMLElement | SVGElement | null>(null);
  const previousFocus = useRef(new WeakMap<HTMLElement, HTMLElement>());
  const suspended = useRef<HTMLElement[]>([]);

  function releaseBackground() {
    for (const item of suspended.current) item.inert = false;
    suspended.current = [];
    document.body.classList.remove("modal-scroll-lock");
  }

  function syncPanel() {
    const panels = document.querySelectorAll<HTMLElement>(".modalPanel[role='dialog']");
    const panel = panels[panels.length - 1] ?? null;
    const previous = active.current;
    const focused = document.activeElement;
    if (panel !== previous) {
      releaseBackground();
      if (focused instanceof HTMLElement || focused instanceof SVGElement) {
        if (!previous) opener.current = focused;
        else if (focused instanceof HTMLElement && previous.contains(focused)) previousFocus.current.set(previous, focused);
      }
      active.current = panel;
      if (!panel) {
        if (opener.current?.isConnected) opener.current.focus({ preventScroll: true });
        opener.current = null;
        return;
      }
      document.body.classList.add("modal-scroll-lock");
      panel.tabIndex = -1;
      const backdrop = panel.closest(".modalBackdrop");
      for (const item of Array.from(backdrop?.parentElement?.children ?? [])) {
        if (item === backdrop || !(item instanceof HTMLElement) || item.inert || item.matches(".toastStack")) continue;
        item.inert = true;
        suspended.current.push(item);
      }
    }
    if (panel && !panel.inert && !panel.contains(focused)) {
      const restore = previousFocus.current.get(panel);
      const target = restore?.isConnected && panel.contains(restore) && !restore.matches(":disabled")
        ? restore : focusableItems(panel)[0] ?? panel;
      target.focus({ preventScroll: true });
    }
  }

  useLayoutEffect(() => {
    // 子面板独立挂载和卸载，不依赖父组件重新渲染。忽略画布和表格的常规更新。
    const observer = new MutationObserver((records) => {
      if (active.current && !active.current.isConnected) return syncPanel();
      for (const record of records) {
        if (record.target instanceof HTMLElement && record.target.matches(".app")) return syncPanel();
        for (const element of Array.from(record.addedNodes)) {
          if (element instanceof Element && (element.matches(".modalPanel") || element.querySelector(".modalPanel"))) {
            return syncPanel();
          }
        }
      }
    });
    observer.observe(document.getElementById("root") ?? document.body, { childList: true, subtree: true });
    syncPanel();
    function handleKeyDown(event: KeyboardEvent) {
      const panel = active.current;
      if (!panel || event.defaultPrevented || event.isComposing) return;
      if (panel.inert) {
        if (event.key === "Escape" || event.key === "Tab") event.preventDefault();
        return;
      }
      if (event.key === "Escape") {
        event.preventDefault();
        // 和鼠标关闭共用操作，保留未保存内容提示和按钮禁用状态。
        panel.querySelector<HTMLButtonElement>("button[data-close-dialog]")?.click();
        return;
      }
      if (event.key !== "Tab") return;
      const items = focusableItems(panel);
      const focused = document.activeElement;
      const index = items.indexOf(focused as HTMLElement);
      if (index < 0 && focused && panel.contains(focused)) {
        // 通过分区导航获得焦点的元素为 tabindex=-1。分区内部仍有可达控件时，沿用浏览器的文档顺序。
        const direction = event.shiftKey ? Node.DOCUMENT_POSITION_PRECEDING : Node.DOCUMENT_POSITION_FOLLOWING;
        if (items.some((item) => focused.compareDocumentPosition(item) & direction)) return;
      }
      if (index >= 0 && (event.shiftKey ? index > 0 : index < items.length - 1)) return;
      event.preventDefault();
      (items[event.shiftKey ? items.length - 1 : 0] ?? panel).focus();
    }
    document.addEventListener("keydown", handleKeyDown);
    return () => {
      observer.disconnect();
      document.removeEventListener("keydown", handleKeyDown);
      active.current = null;
      releaseBackground();
    };
  }, []);
}
