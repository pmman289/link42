import { lazy, useEffect } from "react";
import { ArrowUpFromLine, RefreshCw } from "lucide-react";
import { AsyncPanel } from "../AsyncPanel";
import CreateDialog from "../connections/CreateDialog";
import GreDialog from "../connections/GreDialog";
import WireGuardDialog from "../connections/WireGuardDialog";
import MonitorDialog from "../MonitorDialog";
import { LinkPicker } from "../NetworkOverview";
import { isNodeSelectable, nodeMap } from "../networkOverview";
import { NodeCreateDialog } from "../NodeProvisioning";
import NodeEditor from "../nodes/NodeEditor";
import PluginsDialog from "../nodes/PluginsDialog";
import SettingsDialog from "../SettingsDialog";
import type { TopologyEdge } from "../types";
import { closeBeforeRemoval } from "./dialogPresence";
import type { ConnectionTarget, Dialog, OpenDialog } from "./dialogs";
import { ConfirmDialog, Modal } from "./Modal";
import type { useNavigation } from "./navigation";
import type { useTopologyEditor } from "./Topology";
import { refreshInterval, useNetwork } from "./useNetwork";
import { useNotify, useOperations } from "./useOperations";
import type { ConsoleSession } from "./useSession";

const UpgradeCenter = lazy(() => import("../upgrades/UpgradeCenter"));

type Props = {
  target: Dialog;
  open: OpenDialog;
  account: ConsoleSession;
  theme: "light" | "dark";
  navigation: ReturnType<typeof useNavigation>;
  layout: ReturnType<typeof useTopologyEditor>;
  configure: (edge: TopologyEdge) => void;
};

function ConnectionDialog({ target, open }: { target: ConnectionTarget; open: OpenDialog }) {
  const { node, connections, configs } = useNetwork();
  const notify = useNotify();
  const source = target.kind === "wireguard" ? configs : connections;
  const config = target.kind === "wireguard" && configs.data?.find((item) => item.id === target.configId);
  const gre = target.kind === "gre" && connections.data?.find((item) =>
    item.connection_ref === target.ref && item.protocol_type === "gre");
  const missing = source.data && !config && !gre && !source.error;
  useEffect(() => {
    if (!missing) return;
    open(null);
    notify("info", "该连接已不在节点的配置列表中。");
  }, [missing, notify, open]);

  if (config && node) return <WireGuardDialog key={`${node.id}-${config.id}-${config.source}`}
    config={config} node={node} open={open} />;
  if (gre) return <GreDialog key={gre.connection_ref} item={gre} close={() => open(null)} />;
  return (
    <Modal title="读取连接配置" close={() => open(null)}>
      {source.error ? <div role="alert" className="syncIssue">
        <span>{source.error}</span>
        <button type="button" className="textButton" disabled={source.loading} onClick={() => void source.refresh(true)}>
          <RefreshCw size={15} />重试
        </button>
      </div> : <p className="muted" role="status">正在读取 {node?.name} 的连接信息…</p>}
    </Modal>
  );
}

/** 节点详情和全网视图复用同一套弹窗入口。配置、令牌等表单内容只在各自组件中保留。 */
export function DialogOutlet({ target, open, account, theme, navigation, layout, configure }: Props) {
  const { directory, nodes, node, topology, plugins, refreshLinks, saveNode, refresh } = useNetwork();
  const { settings, branding, username, controllerUrl } = account;
  const { route, navigate } = navigation;
  const notify = useNotify();
  const { run, pending } = useOperations<"token" | "create" | "save" | "delete" | "upgrade">();
  const close = () => open(null);
  const chosen = target.kind === "links" ? topology.edges.filter((edge) => target.ids.includes(edge.id)) : [];
  const removedLink = target.kind === "links" && !chosen.length;
  const editing = target.kind === "editNode" && nodes.find((item) => item.id === target.nodeId);
  const removedNode = !!directory.data && ((target.kind === "editNode" && !editing)
    || (target.kind === "monitor" && !nodes.some((item) => item.id === target.target.nodeId))
    || (["wireguard", "gre", "newConnection", "plugins"].includes(target.kind) && !node));
  useEffect(() => {
    if (removedLink || removedNode) open(null);
  }, [removedNode, removedLink, open]);

  switch (target.kind) {
    case "upgrades":
      return (
        <Modal title={<><ArrowUpFromLine size={20} />Agent 批量升级</>} close={close}
          busy={pending("upgrade")} className="upgradeModal">
          <AsyncPanel name="升级预检">
            <UpgradeCenter busy={pending("upgrade")} submit={(work) => run("upgrade", work)} />
          </AsyncPanel>
        </Modal>
      );
    case "settings":
      return (
        <SettingsDialog branding={branding} username={username} controllerUrl={controllerUrl}
          ready={!!settings.data} error={settings.error} retry={() => void settings.refresh(true)}
          saving={account.pending("settings")} updatingToken={pending("token")}
          save={(event) => account.saveSettings(event, close)} submitToken={(work) => void run("token", work)}
          notify={notify} close={close} />
      );
    case "newNode":
      return (
        <NodeCreateDialog controllerUrl={controllerUrl} notify={notify} close={close} pending={pending("create")}
          submit={(work) => run("create", work)} onCreated={async (created) => {
            navigate("overview");
            saveNode(created);
            void directory.refresh(true);
          }} />
      );
    case "editNode":
      // 构建时的地址只能用于预填。旧节点的安装命令与升级任务必须继承主控实际保存的地址。
      return editing && <NodeEditor key={editing.id} node={editing} controllerUrl={settings.data?.controller_url ?? ""} close={close}
        removed={() => {
          closeBeforeRemoval(close);
          directory.patch((items) => items.filter((item) => item.id !== editing.id));
          if (route.nodeId === editing.id) navigate("overview", null, true);
          void refresh();
        }} />;
    case "plugins":
      return node && <PluginsDialog node={node} plugins={plugins.data ?? []} theme={theme} close={close} />;
    case "links":
      return chosen.length > 0 && <LinkPicker nodes={nodeMap(topology.nodes)} edges={chosen} configure={configure} close={close} />;
    case "reset":
      return (
        <ConfirmDialog title="还原拓扑" label="确认还原" busy={layout.busy} close={close}
          confirm={() => layout.reset(close)} disabled={!layout.canReset}>
          <p className="formNotice">这会清空所有节点的自定义位置，重新使用自动布局。</p>
        </ConfirmDialog>
      );
    case "newConnection":
      return node && <CreateDialog target={target} node={node} open={open} />;
    case "wireguard":
    case "gre":
      return <ConnectionDialog target={target} open={open} />;
    case "monitor":
      return (
        <MonitorDialog key={target.target.key} target={target.target} refreshInterval={refreshInterval} close={close}
          online={nodes.some((item) => item.id === target.target.nodeId && isNodeSelectable(item))}
          pending={pending("save") ? "save" : pending("delete") ? "delete" : null}
          run={(action, work) => void run(action, work)}
          changed={(message) => {
            notify("success", message);
            refreshLinks();
          }} />
      );
  }
}
