import { lazy, useEffect, useMemo, useState, useSyncExternalStore, type KeyboardEvent } from "react";
import { Plug, X } from "lucide-react";
import { api, revisionHeaders } from "../api";
import { AsyncPanel } from "../AsyncPanel";
import { DialogPresence, useDialogClosing } from "../console/dialogPresence";
import { Modal } from "../console/Modal";
import { useNetwork } from "../console/useNetwork";
import { useNotify, useOperations } from "../console/useOperations";
import { formatPluginTaskError, formatUserError } from "../errors";
import { pollAgentTask } from "../pollAgentTask";
import { RequestGeneration, StaleRequestError } from "../requestGeneration";
import type { NodeItem, NodePluginActionResult, NodePluginStatus } from "../types";

const PortInventoryPanel = lazy(() => import("../PortInventoryPanel"));
const BirdPanel = lazy(() => import("../BirdPanel"));
type Props = { node: NodeItem; plugins: NodePluginStatus[]; theme: "dark" | "light"; close: () => void };

export default function PluginsDialog({ node, plugins, theme, close }: Props) {
  const { portWrites } = useNetwork();
  const notify = useNotify();
  const { run, pending } = useOperations(true);
  const requests = useMemo(() => new RequestGeneration(), []);
  const [revision] = useState(node.revision);
  const [error, showError] = useState("");
  const closing = useDialogClosing();
  const [dirty, setDirty] = useState(false);
  const savingPorts = useSyncExternalStore(portWrites.subscribe, portWrites.size) > 0;
  const [tab, setTab] = useState(() => (plugins.find((plugin) => plugin.available) ?? plugins[0])?.type);
  const active = plugins.find((plugin) => plugin.type === tab);
  const online = node.status === "online";
  const available = !!active?.available && online;
  useEffect(() => () => requests.invalidate(), [requests]);
  useEffect(() => {
    if (closing || (!dirty && !savingPorts)) return;
    function preventLoss(event: BeforeUnloadEvent) {
      event.preventDefault();
      event.returnValue = "";
    }
    window.addEventListener("beforeunload", preventLoss);
    return () => window.removeEventListener("beforeunload", preventLoss);
  }, [closing, dirty, savingPorts]);

  async function execute(action: string, payload: Record<string, unknown> = {}) {
    if (!available || !active) return;
    try {
      return await requests.run(async (current) => {
        const result = await api<NodePluginActionResult>(`/api/nodes/${node.id}/plugins/${active.type}/${action}`, {
          method: "POST", headers: revisionHeaders(revision), body: JSON.stringify({ payload }),
        });
        current();
        const task = await pollAgentTask(result.task_id, current, { immediate: true });
        if (!task) {
          notify("info", "插件任务仍在执行，请稍后查看任务进度。");
          return;
        }
        if (task.status !== "succeeded") {
          showError(formatPluginTaskError(task, task.status === "cancelled" ? "插件任务已取消" : undefined));
        }
        return task;
      });
    } catch (failure) {
      if (!(failure instanceof StaleRequestError)) showError(formatUserError(failure));
      return undefined;
    }
  }

  function select(type?: string) {
    if (type && type === tab) return;
    if (tab === "port-inventory") {
      // 历史导航和键盘触发的 click 不一定转移焦点，先让正在编辑的用途提交。
      if (document.activeElement instanceof HTMLInputElement) document.activeElement.blur();
      if (portWrites.size()) return;
    }
    if (dirty && !window.confirm(tab === "port-inventory"
      ? "端口台账有未保存的内容，是否放弃这些修改？"
      : "当前 BIRD 配置有未保存修改，是否放弃这些修改？")) return;
    requests.invalidate();
    if (!type) return close();
    setDirty(false);
    setTab(type);
    document.getElementById("node-plugin-tab-" + type)?.focus();
  }

  function move(event: KeyboardEvent<HTMLButtonElement>, index: number) {
    const count = plugins.length;
    const positions: Record<string, number> = {
      ArrowLeft: (index + count - 1) % count, ArrowRight: (index + 1) % count, Home: 0, End: count - 1,
    };
    const next = positions[event.key];
    if (typeof next !== "number") return;
    event.preventDefault();
    select(plugins[next].type);
  }

  return <>
    <Modal className="nodePluginModal" title={<><Plug size={18} />节点插件</>}
      busy={savingPorts} close={() => select()}
      subtitle={`${node.name} / ${online ? "在线" : "离线"}${savingPorts ? " · 正在保存端口台账…" : ""}`}>
      <div className="nodePluginTabs" role="tablist" aria-label="节点插件">
        {plugins.map((plugin, index) => (
          <button key={plugin.type} type="button" role="tab" id={"node-plugin-tab-" + plugin.type}
            disabled={savingPorts}
            className={plugin.type === tab ? "nodePluginTab active" : "nodePluginTab"}
            aria-selected={plugin.type === tab} aria-controls={"node-plugin-panel-" + plugin.type}
            tabIndex={plugin.type === tab ? 0 : -1} onKeyDown={(event) => move(event, index)}
            onClick={() => select(plugin.type)}>
            <span>{plugin.display_name}</span>
            <small className={plugin.available && online ? "available" : undefined}>
              {plugin.available && online ? "可用" : "不可用"}
            </small>
          </button>
        ))}
      </div>
      <div id={"node-plugin-panel-" + tab} role="tabpanel" tabIndex={0} aria-labelledby={"node-plugin-tab-" + tab}>
        {!available && <div className="empty" role="status">
          {!online ? "节点已离线，请等待 Agent 重新接入。" : !active ? "该插件已不可用。"
            : !active.version_supported
              ? `Agent 版本过低，当前 ${active.agent_version || "未知"}，需要 ${active.min_agent_version} 或更高。`
              : `缺少能力 ${active.missing_capabilities.join(", ") || "未知"}，请检查 Agent 版本。`}
        </div>}
        {tab === "bird" && (
          <AsyncPanel name="BIRD 配置">
            <BirdPanel available={available} theme={theme} execute={execute} notify={notify}
              showError={showError} onDirtyChange={setDirty} />
          </AsyncPanel>
        )}
        {tab === "port-inventory" && (
          <AsyncPanel name="端口台账">
            <PortInventoryPanel nodeId={node.id} nodeRevision={revision} writes={portWrites} available={available}
              saving={savingPorts} onDirtyChange={setDirty}
              execute={(payload) => execute("scan", payload)} notify={notify}
              runAction={(operation, key) => run(key, operation)} actionPending={pending} />
          </AsyncPanel>
        )}
      </div>
    </Modal>
    <DialogPresence>
      {!!error && <Modal title={<><X size={18} />插件执行失败</>}
        subtitle="请根据错误信息调整配置后重试。" close={() => showError("")}>
        <pre className="errorDetail">{error}</pre>
        <div className="actionRow"><button type="button" onClick={() => showError("")}>知道了</button></div>
      </Modal>}
    </DialogPresence>
  </>;
}
