import { useEffect, useRef, useState, type MouseEvent } from "react";
import { flushSync } from "react-dom";
import {
  Activity, CheckCircle2, ChevronDown, CircleAlert, Info, ListChecks, LayoutDashboard, PanelLeftClose, PanelLeftOpen,
  LogOut, Moon, RefreshCw, Server, Settings, Sun, X,
} from "lucide-react";
import type { NetworkView } from "./networkOverview";
import type { Toast } from "./types";
import { MotionButton, useMotion } from "./Motion";
import linkMark from "./link42.svg";

export type Branding = { title: string; logo: string };
export type ThemeControl = { theme: "light" | "dark"; toggleTheme: () => void };

export function SiteLogo({ logo }: Pick<Branding, "logo">) {
  const [failed, setFailed] = useState("");
  const custom = logo && logo !== "/logo.png" && logo !== failed;
  return <img className={custom ? "siteLogo" : "siteLogo defaultLogo"} alt="" src={custom ? logo : linkMark}
    onError={custom ? () => setFailed(logo) : undefined} />;
}

export function Brand({ branding }: { branding: Branding }) {
  return (
    <span className="brand" title={branding.title}>
      <SiteLogo logo={branding.logo} />
      <span>{branding.title === "Link42" ? <>Link<b>42</b></> : branding.title}</span>
    </span>
  );
}

export function ThemeButton({ theme, toggleTheme }: ThemeControl) {
  const { running } = useMotion();
  function switchTheme(event: MouseEvent<HTMLButtonElement>) {
    if (!running || !document.startViewTransition) return toggleTheme();
    const { left, width, top, height } = event.currentTarget.getBoundingClientRect();
    document.documentElement.style.setProperty("--switch-origin", `${left + width / 2}px ${top + height / 2}px`);
    document.startViewTransition(() => flushSync(toggleTheme));
  }
  const label = theme === "dark" ? "切换到日间模式" : "切换到夜间模式";
  return (
    <button type="button" className="toolButton themeButton" aria-label={label} title={label} onClick={switchTheme}>
      {theme === "dark" ? <Sun size={18} /> : <Moon size={18} />}
    </button>
  );
}

export function ToastStack({ items, dismiss }: { items: Toast[]; dismiss: (id: number) => void }) {
  return (
    <div className="toastStack" aria-live="polite" aria-relevant="additions">
      {items.map((item) => {
        const Icon = { success: CheckCircle2, info: Info, error: CircleAlert }[item.type];
        return (
          <div key={item.id} className={`toast ${item.type}`} role={item.type === "error" ? "alert" : "status"}>
            <Icon size={18} /><span>{item.text}</span>
            <button type="button" className="toolButton" onClick={() => dismiss(item.id)} aria-label="关闭通知"><X size={15} /></button>
          </div>
        );
      })}
    </div>
  );
}

type HeaderProps = ThemeControl & {
  branding: Branding;
  user: string;
  view: NetworkView;
  nodeName?: string;
  collapsed: boolean;
  toggleDirectory: () => void;
  onNavigate: (view: NetworkView) => void;
  onSettings: () => void;
  onRefresh: () => void;
  onLogout: () => void;
  refreshing: boolean;
  lastSync: Date | null;
  syncFailed: boolean;
};

const views = [
  { key: "overview", title: "网络概览", icon: LayoutDashboard },
  { key: "nodes", title: "节点列表", icon: Server },
  { key: "links", title: "链路监测", icon: Activity },
  { key: "tasks", title: "任务中心", icon: ListChecks },
] as const;

export function ConsoleHeader({
  branding, user, view, nodeName, collapsed, toggleDirectory, onNavigate, onSettings, onRefresh, onLogout,
  refreshing, lastSync, syncFailed, theme, toggleTheme,
}: HeaderProps) {
  const [open, setOpen] = useState(false);
  const account = useRef<HTMLDivElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (!open) return;
    function closeOutside(event: Event) {
      if (!account.current?.contains(event.target as Node)) setOpen(false);
    }
    document.addEventListener("pointerdown", closeOutside);
    document.addEventListener("focusin", closeOutside);
    return () => {
      document.removeEventListener("pointerdown", closeOutside);
      document.removeEventListener("focusin", closeOutside);
    };
  }, [open]);

  const syncTime = lastSync?.toLocaleTimeString("zh-CN", { hour12: false });
  return (
    <header className="consoleHeader">
      <div className="headerBrand">
        <button type="button" className="brandButton" onClick={() => onNavigate("overview")} aria-label={branding.title + " 网络概览"}>
          <Brand branding={branding} />
        </button>
        <button type="button" className="toolButton directoryToggle" aria-controls="node-directory"
          aria-expanded={!collapsed} title={collapsed ? "展开节点列表" : "收起节点列表"}
          aria-label={collapsed ? "展开节点列表" : "收起节点列表"} onClick={toggleDirectory}>
          {collapsed ? <PanelLeftOpen size={18} /> : <PanelLeftClose size={18} />}
        </button>
      </div>
      <nav className="primaryNav" aria-label="主导航">
        {views.map(({ key, icon: Icon, title }) => (
          <button key={key} type="button" className={`navItem ${key === "nodes" ? "mobileNav" : ""}`}
            aria-current={view === key ? "page" : undefined} onClick={() => onNavigate(key)}>
            <Icon size={18} />{title}
          </button>
        ))}
      </nav>
      <div className="topBar">
        <h1 className="srOnly">{nodeName ? <><span>节点</span><i>/</i>{nodeName}</> : views.find((item) => item.key === view)?.title}</h1>
        <div className="headerTools">
        <span className={`syncTime${syncFailed ? " failed" : ""}`} title={syncTime ? "上次刷新成功于 " + syncTime : ""}>
          <i className="liveDot" />
          {syncFailed ? "同步失败" : syncTime ? `已同步 ${syncTime}` : "正在同步"}
        </span>
        <button type="button" className="toolButton" disabled={refreshing} title="刷新" aria-label="刷新" onClick={onRefresh}>
          <RefreshCw size={17} className={refreshing ? "spinning" : ""} />
        </button>
        <ThemeButton theme={theme} toggleTheme={toggleTheme} />
        <button type="button" className="toolButton settingsButton" onClick={onSettings} title="设置" aria-label="设置">
          <Settings size={18} />
        </button>
        <div className="account" ref={account} onKeyDown={(event) => {
          if (open && event.key === "Escape") {
            event.preventDefault();
            setOpen(false);
            trigger.current?.focus();
          }
        }}>
          <button type="button" ref={trigger} className="accountButton" aria-expanded={open}
            aria-label={`${user} 的账户菜单`} onClick={() => setOpen((value) => !value)}>
            <span className="avatar" aria-hidden="true" data-initial={Array.from(user)[0]?.toUpperCase()} />
            <span className="accountName">{user}</span><ChevronDown size={14} />
          </button>
          {open && (
            <div className="accountMenu">
              <strong>{user}</strong>
              <MotionButton showLabel />
              <button type="button" onClick={() => { setOpen(false); trigger.current?.focus(); onSettings(); }}>
                <Settings size={16} />系统设置
              </button>
              <button type="button" onClick={() => { setOpen(false); onLogout(); }}>
                <LogOut size={16} />退出登录
              </button>
            </div>
          )}
        </div>
        </div>
      </div>
    </header>
  );
}
