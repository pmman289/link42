import { lazy, useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { RefreshCw } from "lucide-react";
import { AsyncPanel } from "../AsyncPanel";
import { ConsoleHeader, type ThemeControl } from "../ConsoleHeader";
import { monitorTarget } from "../monitorTarget";
import { NetworkOverview } from "../NetworkOverview";
import { isNodeSelectable, preferredEnd, type Direction } from "../networkOverview";
import { NodeDirectory } from "../NodeDirectory";
import { nodeServiceManager } from "../nodePlatform";
import NodeWorkspacePanel from "../nodes/NodeWorkspacePanel";
import type { NodeItem, TopologyDisplayEdge, TopologyEdge } from "../types";
import { DialogOutlet } from "./DialogOutlet";
import { DialogPresence } from "./dialogPresence";
import type { Dialog, OpenDialog } from "./dialogs";
import { useNavigation } from "./navigation";
import { Topology, useTopologyEditor } from "./Topology";
import { NetworkContext, useNetwork, useNetworkData } from "./useNetwork";
import { useNotify, useOperations } from "./useOperations";
import type { ConsoleSession } from "./useSession";

const TaskCenter = lazy(() => import("../TaskCenter"));

type DashboardProps = ThemeControl & { account: ConsoleSession; notifications: ReactNode };
type WorkspaceProps = DashboardProps & {
  navigation: ReturnType<typeof useNavigation>;
  dialog: Dialog | null;
  open: OpenDialog;
};

/** 从概览直接配置链路时只变更读取范围，不切换工作区或丢失背景中的筛选。 */
export default function Dashboard(props: DashboardProps) {
  const navigation = useNavigation();
  const { route } = navigation;
  // 每次开关都生成独立状态，即使中间的弹窗已关闭，旧请求也不能再抢占焦点。
  const [panel, setPanel] = useState<{ dialog: Dialog | null }>({ dialog: null });
  const { dialog } = panel;
  const open = useCallback<OpenDialog>((next) => {
    setPanel((current) => current === panel ? { dialog: next } : current);
  }, [panel]);
  const configTarget = dialog?.kind === "wireguard" || dialog?.kind === "gre"
    || (dialog?.kind === "newConnection" && dialog.mode === "managed") ? dialog : null;
  const network = useNetworkData({
    nodeId: configTarget?.nodeId ?? route.nodeId,
    includeTopology: route.view !== "tasks",
    workspace: route.nodeId !== null,
    wireguard: dialog?.kind === "wireguard" || dialog?.kind === "newConnection",
  });
  return (
    <NetworkContext.Provider value={network}>
      <Workspace {...props} dialog={dialog} open={open} navigation={navigation} />
    </NetworkContext.Provider>
  );
}

function Workspace({ account, theme, toggleTheme, notifications, navigation, dialog, open }: WorkspaceProps) {
  const { route, navigate } = navigation;
  const { view, nodeId } = route;
  const network = useNetwork();
  const { nodes, directory, topology, lastSync, syncFailed, refresh } = network;
  const layout = useTopologyEditor(account.username);
  const notify = useNotify();
  const { run, busy } = useOperations<"refresh">();
  const [collapsed, setCollapsed] = useState(false);
  const revealDirectory = useCallback(() => setCollapsed(false), []);
  const [fullscreen, expand] = useState(false);
  const [refreshKey, bumpRefreshKey] = useState(0);
  const selected = nodes.find((item) => item.id === nodeId);
  const entered = useRef<number | null>(null);
  const workspace = useRef<HTMLElement>(null);

  useEffect(() => {
    if (!nodeId) {
      entered.current = null;
      return;
    }
    if (!directory.data) return;
    if (!selected) {
      navigate("overview", null, true);
      notify("info", "所选节点已不在列表中。");
    } else if (entered.current !== nodeId) {
      // 直达一个离线节点时打开设置。已打开的详情在节点掉线时仍可查看。
      entered.current = nodeId;
      if (!isNodeSelectable(selected)) {
        navigate("nodes", null, true);
        open({ kind: "editNode", nodeId });
      }
    }
  }, [nodeId, selected, directory.data, navigate, notify, open]);

  useEffect(() => {
    workspace.current?.scrollTo(0, 0);
  }, [view, nodeId]);

  function selectNode(node: NodeItem) {
    expand(false);
    if (isNodeSelectable(node)) navigate("nodes", node.id);
    else open({ kind: "editNode", nodeId: node.id });
  }

  function configure(link: TopologyEdge) {
    const side = preferredEnd(link, nodes, nodeId);
    if (!side) {
      notify("info", "链路两端均未在线，暂时无法操作连接。");
      return;
    }
    const id = link[`${side}_node_id`];
    if (link.protocol_type === "gre" && link.connection_ref) {
      open({ kind: "gre", nodeId: id, ref: link.connection_ref });
    } else if (link.protocol_type === "wireguard") {
      open({ kind: "wireguard", nodeId: id, configId: link[`${side}_interface_id`] });
    } else notify("info", "暂时无法读取这条链路的配置信息。");
  }

  function monitor(link: TopologyEdge, side: Direction) {
    const id = link[`${side}_node_id`];
    const local = nodes.find((node) => node.id === id);
    open({ kind: "monitor", target: monitorTarget(
      link.protocol_type, link[`${side}_interface_id`], id, local?.name || `节点 #${id}`,
      link[`${side}_interface_name`], undefined, nodeServiceManager(local ?? null),
    ) });
  }

  const canvas = {
    layout, theme, expand, onReset: () => open({ kind: "reset" }),
    openTopologyNode: (id: number) => {
      const node = nodes.find((item) => item.id === id);
      if (node) selectNode(node);
    },
    openTopologyEdge: (group: TopologyDisplayEdge) => {
      if (group.links.length > 1) open({ kind: "links", ids: group.links.map((link) => link.id) });
      else configure(group.links[0] ?? group);
    },
  };
  const add = () => open({ kind: "newNode" });
  const reload = () => void run("refresh", async () => {
    bumpRefreshKey((key) => key + 1);
    await refresh();
  });
  const syncIssue = syncFailed && (
    <div className="syncIssue" role="alert">
      <span>{lastSync ? "刷新失败，当前数据可能已过期。" : "暂时无法读取网络数据，请检查主控连接。"}</span>
      <button type="button" className="textButton" disabled={busy} onClick={reload}>
        <RefreshCw size={14} />重试
      </button>
    </div>
  );

  function content() {
    if (view === "tasks") return <AsyncPanel name="任务中心">
      <TaskCenter nodes={nodes} onSelectNode={selectNode} refreshKey={refreshKey} />
    </AsyncPanel>;
    if (selected) return (
      <NodeWorkspacePanel key={selected.id} node={selected} open={open} back={() => navigate("overview")} retry={reload} />
    );
    if (!lastSync) return !syncFailed && (
      <div className="dashboardCard loadingDashboard" role="status">正在加载网络概览…</div>
    );
    return (
      <NetworkOverview nodes={nodes} topology={topology} showMonitoring={view === "links"}
        canvas={<Topology {...canvas} />} onMonitorView={() => navigate("links")}
        onAdd={add} onSelectNode={selectNode} configure={configure} monitor={monitor}
        onNodes={() => {
          if (window.matchMedia("(max-width: 850px)").matches) navigate("nodes");
          else revealDirectory();
          requestAnimationFrame(() => document.querySelector<HTMLInputElement>(".nodeDirectory input")?.focus());
        }} />
    );
  }

  return (
    <div className="app" data-collapsed={collapsed}>
      <ConsoleHeader branding={account.branding} user={account.username} view={view} onNavigate={navigate}
        collapsed={collapsed} toggleDirectory={() => setCollapsed(!collapsed)}
        nodeName={selected?.name} theme={theme} toggleTheme={toggleTheme}
        onSettings={() => open({ kind: "settings" })} onRefresh={reload} onLogout={account.logout}
        refreshing={busy} lastSync={lastSync} syncFailed={syncFailed} />
      {notifications}
      <main className="networkShell" data-directory={view === "nodes" && !selected ? "open" : "hidden"} data-view={view}>
        <NodeDirectory nodes={nodes} activeId={selected?.id ?? null} ready={!!directory.data} syncIssue={syncIssue}
          onUpgrade={() => open({ kind: "upgrades" })}
          onExpand={revealDirectory} onAdd={add} onEdit={(id) => open({ kind: "editNode", nodeId: id })} onSelect={selectNode} />
        <section ref={workspace} className="workspaceContent" aria-label="网络工作区" tabIndex={-1}>
          <div className="workspaceInner">
            {view !== "tasks" && syncIssue}
            {content()}
          </div>
        </section>
      </main>
      <DialogPresence>{fullscreen && <Topology {...canvas} fullscreen />}</DialogPresence>
      <DialogPresence>
        {/* 退场期间沿用弹窗自己的数据，避免删除成功或切换读取范围时闪回加载页。 */}
        {dialog && <NetworkContext.Provider value={network}>
          <DialogOutlet target={dialog} open={open} account={account} theme={theme}
            navigation={navigation} layout={layout} configure={configure} />
        </NetworkContext.Provider>}
      </DialogPresence>
    </div>
  );
}
