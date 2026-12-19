import { useState, type FormEvent } from "react";
import { Check, Copy, KeyRound, RefreshCw, Server, Trash2, Upload, X } from "lucide-react";
import { api } from "./api";
import { DialogSwitcher } from "./DialogSwitcher";
import { EndpointListInput, EndpointSelect, endpointOptionsFrom } from "./EndpointFields";
import { formatUserError, translateApiDetail, translateTaskText } from "./errors";
import { Field } from "./Fields";
import { nodeEditFormRule } from "./formRules";
import { validateForm } from "./formValidation";
import { statusNames } from "./networkOverview";
import { nodeEndpointOptions, nodeFormPayload } from "./nodeForms";
import { mimicPluginStatus, nodeServiceManager, nodeSystemLabel, workflowStatusLabel } from "./nodePlatform";
import { AgentCredentials } from "./NodeProvisioning";
import type { AgentUpgradePlan, NodeCreateResult, NodeItem, Toast } from "./types";

type Page = "node-info" | "node-agent" | "node-access";
type Action = "save" | "rotate-token" | "delete" | "mimic-install" | "agent-upgrade" | "agent-upgrade-task" | "copy-command";
type Props = {
  node: NodeItem;
  plan: AgentUpgradePlan | null;
  controllerUrl: string;
  pending: (action: Action) => boolean;
  run: (action: Action, request: () => Promise<void>) => void;
  saved: (node: NodeItem) => void;
  remove: () => Promise<void>;
  upgrade: () => Promise<void>;
  refreshPlan: () => Promise<void>;
  copyCommand: () => Promise<void>;
  installMimic: () => Promise<void>;
  notify: (type: Toast["type"], message: string) => void;
  close: () => void;
};

export default function NodeSettingsDialog({
  node, plan, controllerUrl, pending, run, saved, remove, upgrade, refreshPlan, copyCommand, installMimic, notify, close,
}: Props) {
  const [page, setPage] = useState<Page>("node-info");
  const [endpoints, setEndpoints] = useState(() => nodeEndpointOptions(node));
  const [draft, setDraft] = useState("");
  const [token, setToken] = useState("");
  const [confirm, setConfirm] = useState<"rotate-token" | "delete" | null>(null);
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState("");
  const updating = pending("agent-upgrade") || pending("agent-upgrade-task");
  const busy = pending("save") || pending("rotate-token") || pending("delete");
  const mimic = mimicPluginStatus(node);

  async function readPlan() {
    setLoading(true);
    setLoadError("");
    try {
      await refreshPlan();
    } catch (failure) {
      setLoadError(formatUserError(failure));
    } finally {
      setLoading(false);
    }
  }

  function select(next: Page) {
    setPage(next);
    setConfirm(null);
    if (next === "node-agent" && !loading && !plan) void readPlan();
  }

  function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    run("save", async () => {
      const values = validateForm(form, nodeEditFormRule, { endpointIps: endpoints });
      const updated = await api<NodeItem>(`/api/nodes/${node.id}`, {
        method: "PATCH",
        body: JSON.stringify(nodeFormPayload(values, endpoints, node)),
      });
      setEndpoints((items) => items === endpoints ? updated.endpoint_ips : items);
      setDraft((value) => value === draft ? "" : value);
      saved(updated);
      notify("success", "节点信息已保存。");
    });
  }

  async function rotate() {
    const result = await api<NodeCreateResult>(`/api/nodes/${node.id}/rotate-agent-token`, { method: "POST" });
    saved(result.node);
    setToken(result.agent_token);
    setConfirm(null);
    notify("success", "Agent 令牌已轮换，旧令牌已失效。请立即保存新令牌。");
  }

  return (
    <div className="modalBackdrop" role="presentation">
      <section className="modalPanel nodeSettings" role="dialog" aria-modal="true" aria-labelledby="node-edit-title">
        <header className="modalHeader">
          <div>
            <h2 id="node-edit-title"><Server size={18} />节点设置</h2>
            <p className="muted">{node.name} · ID {node.id} · {statusNames[node.status] || node.status}</p>
          </div>
          <button data-close-dialog aria-label="关闭" type="button" className="iconButton" disabled={busy} onClick={close}>
            <X size={18} />
          </button>
        </header>
        <DialogSwitcher label="节点设置分类" active={page} select={select} disabled={busy}
          options={[["node-info", "节点信息"], ["node-agent", "Agent 管理"], ["node-access", "凭据与删除"]]} />
        <form id="node-info" hidden={page !== "node-info"} className="gridForm" onSubmit={save}>
          <Field label="节点名称">
            <input name="name" placeholder="node-a" defaultValue={node.name} required />
          </Field>
          <Field label="节点地域">
            <input name="region" placeholder="例如广州或家庭网络" defaultValue={node.region || ""} />
          </Field>
          <Field label="入口地址" hint="其他节点通过这些地址连接本机。移除在用地址前，请先修改对应连接。" wide requiredMark>
            <EndpointListInput value={endpoints} draft={draft} setDraft={setDraft} onChange={setEndpoints}
              placeholder="输入 IP 或域名，回车添加" onDuplicate={(endpoint) => notify("info", `已添加 ${endpoint}`)} />
          </Field>
          <Field label="固定内网 IPv4" hint="多个 /32 地址用逗号分隔，需自行配置节点系统。">
            <input name="internal_ipv4s" defaultValue={(node.internal_ipv4s || []).join(", ")} placeholder="10.0.0.1/32" />
          </Field>
          <Field label="拓扑展示地址" hint="仅用于展示，留空使用第一个入口地址。">
            <EndpointSelect name="topology_endpoint" options={endpointOptionsFrom(null, endpoints, node.topology_endpoint)}
              defaultValue={node.topology_endpoint === node.endpoint_ips[0] ? "" : node.topology_endpoint || ""}
              placeholder={endpoints[0] || "选择或输入展示地址"} />
          </Field>
          <Field label="GitHub 代理 URL" hint="下载 Agent 和插件时使用，留空直接访问 GitHub。" wide>
            <input name="github_proxy_url" placeholder="https://gh-proxy.example.com/" defaultValue={node.github_proxy_url || ""} />
          </Field>
          <button type="submit" disabled={busy}><Check size={16} />{pending("save") ? "保存中…" : "保存节点"}</button>
        </form>

        <div id="node-agent" hidden={page !== "node-agent"}>
          <section className="modalSection">
            <div className="sectionHeader">
              <div>
                <h3>Agent 升级</h3>
                <p className="muted">{nodeSystemLabel(node)} · {node.agent_version || "未知版本"}</p>
              </div>
              <button type="button" className="secondary" disabled={loading || updating} onClick={() => void readPlan()}>
                <RefreshCw size={15} className={loading ? "spinning" : ""} />刷新升级计划
              </button>
            </div>
            {loadError && <div className="syncIssue" role="alert">{loadError}</div>}
            {!plan && loading && <div className="empty" role="status">正在读取升级计划…</div>}
            {plan && <>
              <div className="upgradeFacts">
                <dl><dt>当前版本</dt><dd>{plan.current_version || node.agent_version || "未知"}</dd></dl>
                <dl><dt>目标版本</dt><dd>{plan.target_version || "无可用版本"}</dd></dl>
                <dl><dt>升级状态</dt><dd>{workflowStatusLabel(plan.status || node.agent_update_status || "未开始")}</dd></dl>
              </div>
              {plan.matched_platform && <p className="muted">匹配平台 {plan.matched_platform}</p>}
              {plan.reason && <p className="muted">{translateApiDetail(plan.reason)}</p>}
              {plan.manual_command && <pre className="tokenBox">{plan.manual_command}</pre>}
              {node.agent_last_error && <p className="muted">上次错误 {translateTaskText(node.agent_last_error)}</p>}
              <div className="actionRow">
                {plan.upgrade_mode === "self_upgrade" ? (
                  <button type="button" disabled={updating || loading || !!loadError} onClick={() => run("agent-upgrade", upgrade)}>
                    <Upload size={16} />{updating ? "升级中…" : "一键升级"}
                  </button>
                ) : plan.manual_command && (
                  <button type="button" className="secondary" onClick={() => run("copy-command", copyCommand)}><Copy size={15} />复制升级命令</button>
                )}
              </div>
            </>}
            <details className="agentCapabilities">
              <summary>已上报能力</summary>
              <p className="muted">{node.agent_capabilities?.join(", ") || "尚未上报能力"}</p>
            </details>
          </section>
          <section className="modalSection">
            <h3>中间层插件</h3>
            <div className="pluginStatus">
              <div>
                <strong>mimic · {mimic.label}</strong>
                <p className="muted">{mimic.detail}</p>
              </div>
              <button type="button" className="secondary" disabled={!mimic.installable || pending("mimic-install")}
                onClick={() => run("mimic-install", installMimic)}>
                <Upload size={16} />{mimic.rebootRequired ? "需重启生效" : pending("mimic-install") ? "安装中…" : "安装最新版"}
              </button>
            </div>
          </section>
        </div>

        <div id="node-access" hidden={page !== "node-access"}>
          <section className="modalSection">
            <h3><KeyRound size={17} />Agent 凭据</h3>
            {token ? <AgentCredentials nodeId={node.id} token={token} controllerUrl={controllerUrl}
              defaultOpenWrt={nodeServiceManager(node) === "openwrt-uci"} notify={notify} />
              : <p className="muted">主控不保留明文令牌。重新安装 Agent 时可轮换令牌。</p>}
            {confirm === "rotate-token" ? (
              <div className="confirmAction" role="group" aria-label="确认轮换令牌">
                <p>轮换后，{node.name} 的旧令牌会立即失效。需在该节点更新令牌才能重新连接。</p>
                <button type="button" className="secondary" disabled={busy} onClick={() => setConfirm(null)}>取消</button>
                <button type="button" className="danger" disabled={busy} onClick={() => run("rotate-token", rotate)}>
                  {busy ? "轮换中…" : "确认轮换"}
                </button>
              </div>
            ) : <button type="button" className="secondary" disabled={busy} onClick={() => setConfirm("rotate-token")}>
              <RefreshCw size={15} />轮换令牌
            </button>}
          </section>
          <section className="modalSection dangerZone">
            <h3>删除节点</h3>
            <p className="muted">请先删除节点下的所有连接配置。</p>
            {confirm === "delete" ? (
              <div className="confirmAction" role="group" aria-label="确认删除节点">
                <p>删除 {node.name} 后，此节点的 Agent 令牌会立即失效。此操作无法撤销。</p>
                <button type="button" className="secondary" disabled={busy} onClick={() => setConfirm(null)}>取消</button>
                <button type="button" className="danger" disabled={busy} onClick={() => run("delete", remove)}>
                  {busy ? "删除中…" : "确认删除"}
                </button>
              </div>
            ) : <button type="button" className="danger" disabled={busy} onClick={() => setConfirm("delete")}>
              <Trash2 size={15} />删除节点
            </button>}
          </section>
        </div>
      </section>
    </div>
  );
}
