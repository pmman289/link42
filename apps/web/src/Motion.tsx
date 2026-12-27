import { createContext, useContext, useEffect, useLayoutEffect, useState, type ReactNode } from "react";
import { Pause, Play } from "lucide-react";

const KEY = "link42.motion";
const query = "(prefers-reduced-motion: reduce)";
const Motion = createContext({ running: false, reduced: false, paused: false, toggle: () => {} });

export function MotionProvider({ children }: { children: ReactNode }) {
  const [paused, setPaused] = useState(() => {
    try { return localStorage.getItem(KEY) === "paused"; } catch { return false; }
  });
  const [reduced, setReduced] = useState(() => window.matchMedia(query).matches);
  const [hidden, setHidden] = useState(document.hidden);
  const running = !reduced && !paused && !hidden;
  useEffect(() => {
    const media = window.matchMedia(query);
    const update = () => setReduced(media.matches);
    const visibility = () => setHidden(document.hidden);
    update();
    visibility();
    media.addEventListener("change", update);
    document.addEventListener("visibilitychange", visibility);
    return () => {
      media.removeEventListener("change", update);
      document.removeEventListener("visibilitychange", visibility);
    };
  }, []);
  useLayoutEffect(() => {
    document.documentElement.dataset.motion = reduced || paused ? "off" : "on";
    document.documentElement.toggleAttribute("data-page-hidden", hidden);
  }, [reduced, paused, hidden]);

  function toggle() {
    try { localStorage.setItem(KEY, paused ? "on" : "paused"); } catch { /* 当前页面仍然生效。 */ }
    setPaused(!paused);
  }

  return <Motion.Provider value={{ running, reduced, paused, toggle }}>{children}</Motion.Provider>;
}

export function useMotion() {
  return useContext(Motion);
}

export function MotionButton({ showLabel = false }: { showLabel?: boolean }) {
  const { reduced, paused, toggle } = useMotion();
  if (reduced) return null;
  const label = paused ? "开启动效" : "暂停动效";
  return (
    <button type="button" className={showLabel ? "motionButton" : "motionButton toolButton"}
      aria-label={label} title={label} onClick={toggle}>
      {paused ? <Play size={16} /> : <Pause size={16} />}{showLabel && label}
    </button>
  );
}
