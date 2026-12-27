import {
  createContext, useContext, useLayoutEffect, useMemo, useRef, useState,
  type ReactElement, type ReactNode, type RefObject,
} from "react";
import { flushSync } from "react-dom";
import { useMotion } from "../Motion";

// 每层只管理自己的遮罩。Portal 中的确认框也能拿到对应的层。
const Backdrop = createContext<{ ref: RefObject<HTMLDivElement>; closing: boolean } | null>(null);

export function useDialogClosing() {
  return useContext(Backdrop)?.closing ?? false;
}

/** 删除成功后，先提交关闭状态，再同步更新资源列表，避免退场时切回加载页。 */
export function closeBeforeRemoval(close: () => void) {
  flushSync(close);
}

export function DialogBackdrop({ children, fullscreen }: { children: ReactNode; fullscreen?: boolean }) {
  const layer = useContext(Backdrop);
  return (
    <div ref={layer?.ref} className={fullscreen ? "modalBackdrop topologyFullscreenBackdrop" : "modalBackdrop"}
      data-closing={layer?.closing ? "" : undefined} role="presentation">
      {children}
    </div>
  );
}

type Props = { children: ReactElement | null | false; onExited?: () => void };

/** 业务状态立即关闭。退场时继续渲染上一次提交的窗口，保留表单和滚动位置。 */
export function DialogPresence({ children, onExited }: Props) {
  const { running } = useMotion();
  const parentClosing = useDialogClosing();
  const open = !!children && !parentClosing;
  const [mounted, setMounted] = useState(open);
  const previous = useRef<ReactElement | null>(null);
  const backdrop = useRef<HTMLDivElement>(null);
  const closing = !open && mounted && running;
  const layer = useMemo(() => ({ ref: backdrop, closing }), [closing]);

  useLayoutEffect(() => {
    if (closing) return;
    if (!open && previous.current) onExited?.();
    previous.current = open ? children : null;
    if (open !== mounted) setMounted(open);
  }, [children, closing, mounted, onExited, open]);

  useLayoutEffect(() => {
    if (!closing) return;
    const element = backdrop.current;
    const panel = element?.querySelector<HTMLElement>(":scope > .modalPanel");
    if (!element || !panel || !element.getAnimations) {
      setMounted(false);
      return;
    }
    // 遮罩仍拦住指针。背景滚动和焦点由 useModalFocus 在实际卸载后恢复。
    panel.inert = true;
    // 只等这两层的过渡，避免等待拓扑和加载指示器的循环动画。
    const transitions = [...element.getAnimations(), ...panel.getAnimations()]
      .filter((animation) => "transitionProperty" in animation);
    let cancelled = false;
    void Promise.allSettled(transitions.map((animation) => animation.finished)).then(() => {
      if (!cancelled) setMounted(false);
    });
    return () => {
      cancelled = true;
      panel.inert = false;
    };
  }, [closing]);

  return <Backdrop.Provider value={layer}>{closing ? previous.current : open && children}</Backdrop.Provider>;
}
