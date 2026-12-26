import { useState, type FormEvent } from "react";
import { GitBranch, Network, Plus, ShieldCheck } from "lucide-react";
import { api } from "../api";
import ConfigNavigation from "../ConfigNavigation";
import type { CreateTarget, OpenDialog } from "../console/dialogs";
import { Modal } from "../console/Modal";
import { useNetwork } from "../console/useNetwork";
import { useNotify, useOperations } from "../console/useOperations";
import { FormSection } from "../Fields";
import { wireGuardConfigFormRule } from "../formRules";
import { prepareForm } from "../formValidation";
import { supportsGre } from "../greForms";
import { InterfaceFields, PeerFields } from "../ManualWireGuardEditor";
import { isNodeSelectable } from "../networkOverview";
import type { ConfigItem, ManagedCreateProtocol, NodeItem } from "../types";
import { manualInterfacePayload } from "../wireguardForms";
import { GreForm } from "./GreForm";
import { ManagedForm } from "./ManagedForm";

type Props = { target: CreateTarget; node: NodeItem; open: OpenDialog };

export default function CreateDialog({ target, node, open }: Props) {
  const { nodes, saveConfig, saveGre, candidates, configs } = useNetwork();
  const managed = target.mode === "managed";
  const replacing = managed ? target.replaceId : undefined;
  const [protocol, select] = useState<ManagedCreateProtocol | null>(replacing ? "wireguard" : null);
  const online = isNodeSelectable(node);
  const peers = nodes.filter((item) => item.id !== node.id && isNodeSelectable(item));
  const allowGre = supportsGre(node) && (!managed || peers.some(supportsGre));
  const notify = useNotify();
  const { run, busy } = useOperations<"create">();
  const create = (work: () => Promise<void>) => void run("create", work);
  const close = () => open(null);

  function showConfig(config: ConfigItem) {
    saveConfig(config);
    open({ kind: "wireguard", configId: config.id, nodeId: node.id });
  }

  function saveManual(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const values = prepareForm(form, wireGuardConfigFormRule, notify);
    if (!values) return;
    create(async () => {
      if (!online) throw new Error("节点已离线，无法创建 WireGuard 配置。");
      const result = await api<ConfigItem>(`/api/nodes/${node.id}/wireguard/configs`, {
        method: "POST", body: JSON.stringify(manualInterfacePayload(values, "create")),
      });
      if (!form.isConnected) return;
      showConfig(result);
      notify("success", "WireGuard 配置已添加。");
    });
  }

  if (!protocol) return (
    <Modal className="protocolSelectModal" title={<><Plus size={18} />选择连接协议</>} close={close}
      subtitle={managed ? "由主控统一管理双方节点。" : "只管理当前节点，对端由你自行配置。"}>
      <div className="protocolChoice protocolChoiceModal" role="group" aria-label="连接协议">
        <button type="button" className="protocolCard" disabled={!online || (managed && !peers.length)}
          onClick={() => select("wireguard")}>
          <span className="protocolCardIcon"><ShieldCheck size={22} /></span>
          <span className="protocolCardBody">
            <span className="protocolCardTitle"><strong>WireGuard</strong><em>加密</em></span>
            <small>{managed ? "支持自动生成密钥、独立入口映射和连接中间层。" : "创建本端接口和唯一 Peer，适合连接外部设备。"}</small>
            <span className="protocolCardMeta">{managed ? "自动部署并启动双方" : "部署前预览并确认差异"}</span>
          </span>
        </button>
        <button type="button" className="protocolCard" disabled={!allowGre} onClick={() => select("gre")}>
          <span className="protocolCardIcon"><Network size={22} /></span>
          <span className="protocolCardBody">
            <span className="protocolCardTitle"><strong>GRE</strong><em>IPv4 / IPv6</em></span>
            <small>三层隧道不加密，底层网络需要允许 GRE 通过。</small>
            <span className="protocolCardMeta">{managed ? "自动部署并启动双方" : "直接部署并启动本端"}</span>
          </span>
        </button>
      </div>
      {!allowGre && <p className="protocolChoiceHint">{managed ? "GRE 需要双方节点在线且均支持 GRE。" : "当前节点尚未上报 GRE 能力。"}</p>}
    </Modal>
  );

  const name = protocol === "gre" ? "GRE" : "WireGuard";
  const title = managed ? `创建 ${name} 受管连接` : `手动创建 ${name}`;
  const notice = managed ? "创建后将自动下发、启动双方配置并设置开机自启。"
    : protocol === "gre" ? "创建后直接部署本端 GRE。" : "添加配置后，请预览差异并确认部署。";
  return (
    <Modal className="configPanel" title={<><GitBranch size={18} />{title}</>} close={close}
      subtitle={`${node.name} · ${notice}`} busy={busy} navigation={<ConfigNavigation />}>
      {!online && <div role="status" className="empty">节点已离线，等待重新接入后再保存。</div>}
      {protocol === "gre" ? (
        <GreForm node={node} managed={managed} busy={busy} run={create} saved={(item) => {
          saveGre(item);
          open({ kind: "gre", nodeId: node.id, ref: item.connection_ref });
          notify("success", `GRE 连接 ${item.name} 已创建，${managed ? "双方" : "本端"}部署和启动任务已下发。`);
        }} />
      ) : managed ? (
        <ManagedForm node={node} busy={busy} run={create} replaceId={replacing} created={(local, peer) => {
          showConfig(local);
          void configs.refresh(true);
          void candidates.refresh(true);
          notify("success", `已创建 ${local.name} / ${peer.name}，两端部署和开机自启任务已下发。`);
        }} />
      ) : (
        <form className="gridForm describedForm" onSubmit={saveManual}>
          <FormSection title="本端接口"><InterfaceFields online={online && !busy} /></FormSection>
          <FormSection title="对端配置" hint="可稍后添加。填写任何对端参数时，请同时提供对端公钥。">
            <PeerFields online={online && !busy} create />
          </FormSection>
          <button type="submit" disabled={!online || busy}><Plus size={16} />{busy ? "添加中" : "添加配置"}</button>
        </form>
      )}
    </Modal>
  );
}
