import { useState, type FormEvent } from "react";
import { Check, Copy, Plus, Server, X } from "lucide-react";
import { buildAgentPromptCommand } from "./agentInstall";
import { api } from "./api";
import { DialogBackdrop, useDialogClosing } from "./console/dialogPresence";
import { EndpointListInput } from "./EndpointFields";
import { Field } from "./Fields";
import { nodeCreateFormRule } from "./formRules";
import { prepareForm } from "./formValidation";
import { formText } from "./formValues";
import { issuedControllerUrl, nodeFormPayload } from "./nodeForms";
import { RegionField } from "./nodes/RegionField";
import type { NodeCreateResult, NodeItem, Toast } from "./types";

type Notify = (type: Toast["type"], message: string) => void;
type CredentialsProps = {
  nodeId: number;
  token: string;
  controllerUrl: string;
  defaultOpenWrt?: boolean;
  notify: Notify;
};

export function AgentInstallLocationNotice() {
  return (
    <p className="formNotice">
      下方命令用于默认实例。自定义实例请在 <code>env</code> 后按原安装值指定
      <code> LINK42_AGENT_SERVICE_NAME</code>、<code>LINK42_ENV_DIR</code>、
      <code>LINK42_AGENT_BIN</code> 和 <code>LINK42_INSTALL_DIR</code>，避免覆盖其他服务。
    </p>
  );
}

/** 创建和轮换都只展示一次，不把令牌写进全局通知、浏览器缓存或 URL。 */
export function AgentCredentials({ nodeId, token, controllerUrl, defaultOpenWrt = false, notify }: CredentialsProps) {
  const [openWrt, setOpenWrt] = useState(defaultOpenWrt);
  const closing = useDialogClosing();
  const command = buildAgentPromptCommand(controllerUrl, nodeId, openWrt);

  async function copy(value: string, label: string) {
    try {
      await navigator.clipboard.writeText(value);
      notify("success", `${label}已复制。`);
    } catch {
      notify("info", "浏览器无法写入剪贴板，请手动选择并复制下方内容。");
    }
  }

  return (
    <div className="agentCredentials">
      {command
        ? <p>请先执行安装命令，等终端提示输入 Agent 令牌时再粘贴下方令牌。输入时不会回显，关闭窗口后无法再次查看令牌。</p>
        : <p role="status">请先保存令牌，关闭窗口后无法再次查看。要生成安装命令，请在节点信息中保存节点可访问的主控地址，再返回此页。</p>}
      <div className="actionRow">
        <strong>Agent 令牌</strong>
        <button type="button" className="secondary" onClick={() => void copy(token, "令牌")}><Copy size={15} /> 复制令牌</button>
      </div>
      <pre className="tokenBox" dir="ltr">{closing ? "•".repeat(token.length) : token}</pre>
      {command && (
        <>
          <div className="actionRow">
            <strong>安装命令</strong>
            <select aria-label="节点系统" value={openWrt ? "openwrt" : "linux"} onChange={(event) => setOpenWrt(event.target.value === "openwrt")}>
              <option value="linux">Linux（sudo）</option>
              <option value="openwrt">OpenWrt（root）</option>
            </select>
          </div>
          {controllerUrl.trim().toLowerCase().startsWith("http://") &&
            <p className="formNotice dangerText">此主控使用 HTTP。建议先配置 HTTPS，再通过网络下载脚本和提交凭据。</p>}
          <AgentInstallLocationNotice />
          <pre className="tokenBox" dir="ltr">{command}</pre>
          <button type="button" onClick={() => void copy(command, "安装命令")}><Copy size={15} /> 复制安装命令</button>
          <details className="advancedDetails">
            <summary>非交互安装</summary>
            <p>将命令中的 <code>LINK42_AGENT_TOKEN_PROMPT=1</code> 替换为 <code>LINK42_AGENT_TOKEN_FILE=/private/path</code>，
              路径改为节点上的令牌文件。文件需由 root 持有，权限设为 0400 或 0600。只写一行令牌，路径中不能有符号链接，文件不能有额外的硬链接。</p>
          </details>
        </>
      )}
    </div>
  );
}

type CreateProps = {
  controllerUrl: string;
  pending: boolean;
  notify: Notify;
  submit: (work: () => Promise<void>) => Promise<void>;
  onCreated: (node: NodeItem) => Promise<void>;
  close: () => void;
};

export function NodeCreateDialog({ controllerUrl, pending, notify, submit, onCreated, close }: CreateProps) {
  const [endpoints, setEndpoints] = useState<string[]>([]);
  const [draft, setDraft] = useState("");
  const [created, setCreated] = useState<(NodeCreateResult & { controllerUrl: string }) | null>(null);

  function createNode(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = prepareForm(event.currentTarget, nodeCreateFormRule, notify, { endpointIps: endpoints });
    if (!form) return;
    void submit(async () => {
      const response = await api<NodeCreateResult>("/api/nodes", {
        method: "POST", body: JSON.stringify(nodeFormPayload(form, endpoints)),
      });
      setCreated({ ...response, controllerUrl: issuedControllerUrl(response, formText(form, "controller_url")) });
      await onCreated(response.node);
    });
  }

  return (
    <DialogBackdrop>
      <section className="modalPanel compactModal" role="dialog" aria-modal="true" aria-labelledby="node-create-title">
        <header className="modalHeader">
          <div>
            <h2 id="node-create-title"><Server size={18} /> {created ? "节点已创建" : "添加节点"}</h2>
            <p className="muted">{created
              ? `${created.node.name} · 节点 ID ${created.node.id}`
              : "入口地址用于受管节点之间互联。"}</p>
          </div>
          <button data-close-dialog aria-label="关闭" type="button" className="iconButton" disabled={pending && !created} onClick={close}>
            <X size={18} />
          </button>
        </header>
        {created ? (
          <>
            <AgentCredentials nodeId={created.node.id} token={created.agent_token} controllerUrl={created.controllerUrl} notify={notify} />
            <div className="actionRow">
              <button type="button" className="secondary" onClick={close}><Check size={16} /> 完成</button>
            </div>
          </>
        ) : (
          <form onSubmit={createNode} className="gridForm">
            <Field label="节点名称" hint="用于节点列表、拓扑图和连接表单中识别这台机器，例如 guangzhou-01。">
              <input name="name" placeholder="node-a" disabled={pending} maxLength={80} required />
            </Field>
            <Field label="主控地址" hint="保存为此节点的安装和升级地址。可在节点设置中清空，改用系统地址。">
              <input name="controller_url" placeholder="https://panel.example.org" defaultValue={controllerUrl}
                disabled={pending} maxLength={255} spellCheck={false} autoCapitalize="none" required />
            </Field>
            <Field label="入口地址" hint="记录其它节点可用于连接本机的地址，可添加多个公网 IP、内网 IP 或域名。可直接保存，也可按回车继续添加。" wide requiredMark>
              <EndpointListInput
                disabled={pending}
                value={endpoints}
                onChange={setEndpoints}
                draft={draft}
                setDraft={setDraft}
                placeholder="203.0.113.10"
                onDuplicate={(endpoint) => notify("info", `已有该入口地址：${endpoint}`)}
              />
            </Field>
            <Field label="固定内网 IPv4（/32，可多条）" hint="只在主控登记地址，节点系统仍需单独配置。" wide>
              <input name="internal_ipv4s" placeholder="10.0.0.1/32" disabled={pending} />
            </Field>
            <RegionField disabled={pending} />
            <Field label="拓扑展示地址" hint="只用于拓扑卡片。留空时显示第一个入口地址。">
              <input name="topology_endpoint" placeholder="10.10.0.1" disabled={pending} maxLength={255} />
            </Field>
            <button type="submit" disabled={pending}><Plus size={16} /> {pending ? "创建中" : "创建节点"}</button>
          </form>
        )}
      </section>
    </DialogBackdrop>
  );
}
