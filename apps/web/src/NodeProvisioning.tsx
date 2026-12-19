import { useState, type FormEvent } from "react";
import { Check, Copy, Plus, Server, X } from "lucide-react";
import { buildAgentInstallCommand } from "./agentInstall";
import { api } from "./api";
import { EndpointListInput } from "./EndpointFields";
import { Field } from "./Fields";
import { nodeCreateFormRule } from "./formRules";
import { validateForm } from "./formValidation";
import { formText } from "./formValues";
import { nodeFormPayload } from "./nodeForms";
import type { NodeCreateResult, NodeItem, Toast } from "./types";

type Notify = (type: Toast["type"], message: string) => void;
type CredentialsProps = {
  nodeId: number;
  token: string;
  controllerUrl: string;
  defaultOpenWrt?: boolean;
  notify: Notify;
};

/** 创建和轮换都只展示一次，不把令牌写进全局通知、浏览器缓存或 URL。 */
export function AgentCredentials({ nodeId, token, controllerUrl, defaultOpenWrt = false, notify }: CredentialsProps) {
  const [openWrt, setOpenWrt] = useState(defaultOpenWrt);
  const command = buildAgentInstallCommand(controllerUrl, nodeId, token, openWrt);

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
      <p>关闭后无法再次查看令牌。请先复制安装命令或单独保存令牌。</p>
      <div className="actionRow">
        <strong>Agent 令牌</strong>
        <button type="button" className="secondary" onClick={() => void copy(token, "令牌")}><Copy size={15} /> 复制令牌</button>
      </div>
      <pre className="tokenBox" dir="ltr">{token}</pre>
      <div className="actionRow">
        <strong>安装命令</strong>
        <select aria-label="节点系统" value={openWrt ? "openwrt" : "linux"} onChange={(event) => setOpenWrt(event.target.value === "openwrt")}>
          <option value="linux">Linux（sudo）</option>
          <option value="openwrt">OpenWrt（root）</option>
        </select>
      </div>
      {command ? (
        <>
          <pre className="tokenBox" dir="ltr">{command}</pre>
          <button type="button" onClick={() => void copy(command, "安装命令")}><Copy size={15} /> 复制安装命令</button>
        </>
      ) : <p className="muted">请保存令牌，并在系统设置中填写节点可访问的完整主控地址。</p>}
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
    const element = event.currentTarget;
    void submit(async () => {
      const form = validateForm(element, nodeCreateFormRule, { endpointIps: endpoints });
      const response = await api<NodeCreateResult>("/api/nodes", {
        method: "POST", body: JSON.stringify(nodeFormPayload(form, endpoints)),
      });
      setCreated({ ...response, controllerUrl: formText(form, "controller_url") });
      await onCreated(response.node);
    });
  }

  return (
    <div className="modalBackdrop" role="presentation">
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
              <input name="name" placeholder="node-a" required />
            </Field>
            <Field label="主控地址" hint="写入该节点的 Agent 安装命令；必须是这台节点能够访问到的完整 HTTP/HTTPS 地址。">
              <input name="controller_url" placeholder="http://192.168.123.20:8000" defaultValue={controllerUrl} required />
            </Field>
            <Field label="入口地址" hint="记录其它节点可用于连接本机的地址，可添加多个公网 IP、内网 IP 或域名。可直接保存，也可按回车继续添加。" wide requiredMark>
              <EndpointListInput
                value={endpoints}
                onChange={setEndpoints}
                draft={draft}
                setDraft={setDraft}
                placeholder="203.0.113.10"
                onDuplicate={(endpoint) => notify("info", `已有该入口地址：${endpoint}`)}
              />
            </Field>
            <Field label="固定内网 IPv4（/32，可多条）" hint="仅登记地址；请自行配置节点系统。" wide>
              <input name="internal_ipv4s" placeholder="10.0.0.1/32" />
            </Field>
            <Field label="节点地域" hint="用于节点筛选和地域分组，例如 广州、东京、家庭网络；不影响连接配置。">
              <input name="region" placeholder="广州" />
            </Field>
            <Field label="拓扑展示地址" hint="只用于拓扑节点卡片上的地址文字，不参与连接；留空显示第一个入口地址。">
              <input name="topology_endpoint" placeholder="10.10.0.1" />
            </Field>
            <button type="submit" disabled={pending}><Plus size={16} /> {pending ? "创建中" : "创建节点"}</button>
          </form>
        )}
      </section>
    </div>
  );
}
