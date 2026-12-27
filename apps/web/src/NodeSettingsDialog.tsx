import { useState, type FormEvent } from "react";
import { Check, Copy, KeyRound, RefreshCw, Server, Trash2, Upload, X } from "lucide-react";
import { normalizeControllerUrl } from "./agentInstall";
import { api, revisionHeaders } from "./api";
import { DialogBackdrop } from "./console/dialogPresence";
import { DialogSwitcher } from "./DialogSwitcher";
import { formatDateTime } from "./dateTime";
import { EndpointListInput, EndpointSelect, endpointOptionsFrom } from "./EndpointFields";
import { translateApiDetail, translateTaskText } from "./errors";
import { Field } from "./Fields";
import { nodeEditFormRule } from "./formRules";
import { prepareForm } from "./formValidation";
import { statusNames } from "./networkOverview";
import { issuedControllerUrl, nodeEndpointOptions, nodeFormPayload } from "./nodeForms";
import { RegionField } from "./nodes/RegionField";
import { mimicPluginStatus, nodeServiceManager, nodeSystemLabel, workflowStatusLabel } from "./nodePlatform";
import { AgentCredentials, AgentInstallLocationNotice } from "./NodeProvisioning";
import type { AgentUpgradePlan, NodeCreateResult, NodeItem, Toast } from "./types";

type Page = "node-info" | "node-agent" | "node-access";
type Action = "save" | "rotate-token" | "delete" | "preview-retirement" | "mimic-install" | "agent-upgrade" | "agent-upgrade-task" | "copy-command";
type RetirementPreview = {
  name: string;
  revision: string;
  last_seen_at: string | null;
  wireguard_count: number;
  gre_count: number;
  unfinished_tasks: number;
  peer_nodes: string[];
};
type Props = {
  node: NodeItem;
  revision?: string | null;
  plan: AgentUpgradePlan | null;
  loading: boolean;
  loadError?: string;
  controllerUrl: string;
  pending: (action: Action) => boolean;
  run: (action: Action, request: () => Promise<void>) => void;
  saved: (node: NodeItem) => void;
  remove: (retirement?: Pick<RetirementPreview, "name" | "revision">) => Promise<void>;
  upgrade: () => Promise<void>;
  refreshPlan: () => Promise<void>;
  copyCommand: () => Promise<void>;
  installMimic: () => Promise<void>;
  notify: (type: Toast["type"], message: string) => void;
  close: () => void;
};

function topologyDefault(node: NodeItem) {
  return node.topology_endpoint === node.endpoint_ips[0] ? "" : node.topology_endpoint || "";
}

export default function NodeSettingsDialog({
  node, revision, plan, loading, loadError, controllerUrl, pending, run, saved, remove, upgrade, refreshPlan,
  copyCommand, installMimic, notify, close,
}: Props) {
  const [page, setPage] = useState<Page>("node-info");
  const [endpoints, setEndpoints] = useState(() => nodeEndpointOptions(node));
  const [draft, setDraft] = useState("");
  // 表单初值只在成功保存后更新，心跳和目录轮询不能重置手动输入。
  const [topology, setTopology] = useState(() => topologyDefault(node));
  const [controller, setController] = useState(node.agent_controller_url ?? "");
  const [credentials, setCredentials] = useState<{ token: string; controllerUrl: string } | null>(null);
  const savedController = credentials?.controllerUrl ?? node.agent_controller_url ?? controllerUrl;
  const inheritedController = node.agent_controller_url ? controllerUrl : savedController;
  const controllerChanged = controller.trim() !== (node.agent_controller_url ?? "");
  const stale = !!(revision && node.revision && revision !== node.revision);
  const [confirm, setConfirm] = useState<"rotate-token" | "delete" | RetirementPreview | null>(null);
  const [typedName, setTypedName] = useState("");
  const retirement = node.status === "offline" && confirm && typeof confirm === "object" && confirm.name === node.name &&
    confirm.last_seen_at === node.last_seen_at ? confirm : null;
  const updating = pending("agent-upgrade") || pending("agent-upgrade-task");
  const busy = pending("save") || pending("rotate-token") || pending("delete") || pending("preview-retirement");
  const mimic = mimicPluginStatus(node);

  function select(next: Page) {
    setPage(next);
    setConfirm(null);
    if (next === "node-agent" && !stale && !loading && !plan) void refreshPlan();
  }

  function previewRetirement() {
    select("node-access");
    setTypedName("");
    run("preview-retirement", async () => {
      const preview = await api<RetirementPreview>(`/api/nodes/${node.id}/retirement`);
      setConfirm(preview);
    });
  }

  function retire() {
    if (!retirement || typedName !== retirement.name || node.status !== "offline") return;
    run("delete", async () => {
      try {
        await remove({ name: typedName, revision: retirement.revision });
      } finally {
        setConfirm(null);
      }
    });
  }

  function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const values = prepareForm(event.currentTarget, nodeEditFormRule, notify, { endpointIps: endpoints, savedRegion: node.region });
    if (!values) return;
    run("save", async () => {
      const updated = await api<NodeItem>(`/api/nodes/${node.id}`, {
        method: "PATCH",
        headers: revisionHeaders(revision),
        body: JSON.stringify(nodeFormPayload(values, endpoints, node)),
      });
      setEndpoints(updated.endpoint_ips);
      setDraft("");
      setTopology(topologyDefault(updated));
      setController(updated.agent_controller_url ?? "");
      if (updated.agent_controller_url !== node.agent_controller_url) {
        setCredentials((current) => current && { ...current, controllerUrl: updated.agent_controller_url ?? controllerUrl });
      }
      saved(updated);
      notify("success", "节点信息已保存。");
    });
  }

  async function rotate() {
    const result = await api<NodeCreateResult>(`/api/nodes/${node.id}/rotate-agent-token`, {
      method: "POST", headers: revisionHeaders(revision),
    });
    saved(result.node);
    setCredentials({ token: result.agent_token, controllerUrl: issuedControllerUrl(result, controllerUrl) });
    setConfirm(null);
    notify("success", "Agent 令牌已轮换，旧令牌已失效。请立即保存新令牌。");
  }

  return (
    <DialogBackdrop>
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
        {stale && <div className="syncIssue" role="alert">
          节点信息或凭据已改变。请保留需要的输入，关闭并重新打开节点设置。
        </div>}
        <DialogSwitcher label="节点设置分类" active={page} select={select} disabled={busy}
          options={[["node-info", "节点信息"], ["node-agent", "Agent 管理"], ["node-access", "凭据与删除"]]} />
        {!stale && page !== "node-info" && controllerChanged && <p className="formNotice" role="status">
          主控地址尚未保存。安装命令和升级计划仍使用已保存的地址。
        </p>}
        <form id="node-info" hidden={page !== "node-info"} className="gridForm" onSubmit={save}>
          {node.status === "offline" && <div className="offlineNotice">
            <span>节点已离线 · {node.last_seen_at ? `上次心跳 ${formatDateTime(node.last_seen_at)}` : "尚未上报心跳"}</span>
            <button type="button" className="textButton" disabled={busy} onClick={previewRetirement}>查看退役选项</button>
          </div>}
          <Field label="节点名称">
            <input name="name" placeholder="node-a" disabled={busy} defaultValue={node.name} required />
          </Field>
          <RegionField initial={node.region} disabled={busy} />
          <Field label="入口地址" hint="其他节点通过这些地址连接本机。移除在用地址前，请先修改对应连接。" wide requiredMark>
            <EndpointListInput disabled={busy} value={endpoints} draft={draft} setDraft={setDraft} onChange={setEndpoints}
              placeholder="输入 IP 或域名，回车添加" onDuplicate={(endpoint) => notify("info", `已添加 ${endpoint}`)} />
          </Field>
          <Field label="固定内网 IPv4" hint="多个 /32 地址用逗号分隔，需自行配置节点系统。">
            <input name="internal_ipv4s" disabled={busy} defaultValue={(node.internal_ipv4s || []).join(", ")} placeholder="10.0.0.1/32" />
          </Field>
          <Field label="拓扑展示地址" hint="仅用于展示，留空使用第一个入口地址。">
            <EndpointSelect name="topology_endpoint" disabled={busy} options={endpointOptionsFrom(null, endpoints, topology)}
              defaultValue={topology}
              placeholder={endpoints[0] || "选择或输入展示地址"} />
          </Field>
          <Field label="Agent 主控地址" hint="用于安装和升级，留空跟随系统设置。保存不会更改节点本地配置，请与 Agent 实际使用的地址保持一致。" wide>
            <input name="agent_controller_url" disabled={busy} value={controller} onChange={(event) => setController(event.currentTarget.value)}
              maxLength={255} spellCheck={false} autoCapitalize="none" placeholder={normalizeControllerUrl(inheritedController) ?? "当前没有可用的系统地址"} />
          </Field>
          <Field label="GitHub 代理 URL" hint="下载 Agent 和插件时使用，留空直接访问 GitHub。" wide>
            <input name="github_proxy_url" disabled={busy} placeholder="https://gh-proxy.example.com/" defaultValue={node.github_proxy_url || ""} />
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
              <button type="button" className="secondary" disabled={stale || loading || updating} onClick={() => void refreshPlan()}>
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
              {plan.manual_command && <>
                <AgentInstallLocationNotice />
                <pre className="tokenBox" dir="ltr">{plan.manual_command}</pre>
              </>}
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
          {node.status === "offline" && <section className="modalSection dangerZone">
            <h3>退役离线节点</h3>
            <p className="muted">仅适用于已永久停用的设备。暂时掉线或需要重新接入时，请保留节点。</p>
            {retirement ? (
              <div className="retirementReview" role="group" aria-label="确认退役离线节点">
                <dl className="upgradeFacts">
                  <div><dt>WireGuard 配置</dt><dd>{retirement.wireguard_count}</dd></div>
                  <div><dt>GRE 连接</dt><dd>{retirement.gre_count}</dd></div>
                  <div><dt>未完成任务</dt><dd>{retirement.unfinished_tasks}</dd></div>
                </dl>
                {retirement.peer_nodes.length > 0 && <p>保留对端节点（{retirement.peer_nodes.join("、")}）的配置，转为单端管理。请单独检查对端的隧道和中间层服务。</p>}
                <div className="confirmAction">
                  <p>主控将移除该节点及其配置、监测、端口记录和任务，原令牌立即失效。不会停止设备上的服务或清理文件。此操作无法撤销。</p>
                  <label htmlFor="retire-node-name">输入节点名称 <strong>{node.name}</strong> 确认退役</label>
                  <input id="retire-node-name" autoComplete="off" spellCheck={false} value={typedName} disabled={busy}
                    onChange={(event) => setTypedName(event.currentTarget.value)} />
                  <button type="button" className="secondary" disabled={busy} onClick={() => setConfirm(null)}>取消</button>
                  <button type="button" className="danger" disabled={busy || typedName !== retirement.name} onClick={retire}>
                    {pending("delete") ? "退役中…" : "确认退役"}
                  </button>
                </div>
              </div>
            ) : <button type="button" className="secondary" disabled={busy} onClick={previewRetirement}>
              {pending("preview-retirement") ? "正在检查关联资源…" : "查看退役影响"}
            </button>}
          </section>}
          <section className="modalSection" hidden={!!retirement}>
            <h3><KeyRound size={17} />Agent 凭据</h3>
            {credentials ? <AgentCredentials nodeId={node.id} {...credentials}
              defaultOpenWrt={nodeServiceManager(node) === "openwrt-uci" || node.agent_platform?.is_openwrt === true} notify={notify} />
              : <p className="muted">主控不保留明文令牌。重新安装 Agent 时可轮换令牌。</p>}
            {confirm === "rotate-token" ? (
              <div className="confirmAction" role="group" aria-label="确认轮换令牌">
                <p>轮换后，{node.name} 的旧令牌会立即失效。需在该节点更新令牌才能重新连接。</p>
                {!normalizeControllerUrl(savedController) && <p>当前没有可用的主控地址。轮换后只能查看令牌，可先在节点信息中保存主控地址。</p>}
                <button type="button" className="secondary" disabled={busy} onClick={() => setConfirm(null)}>取消</button>
                <button type="button" className="danger" disabled={busy} onClick={() => run("rotate-token", rotate)}>
                  {busy ? "轮换中…" : "确认轮换"}
                </button>
              </div>
            ) : <button type="button" className="secondary" disabled={busy} onClick={() => setConfirm("rotate-token")}>
              <RefreshCw size={15} />轮换令牌
            </button>}
          </section>
          <section className="modalSection dangerZone" hidden={!!retirement}>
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
    </DialogBackdrop>
  );
}
