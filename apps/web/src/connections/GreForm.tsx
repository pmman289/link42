import { useState, type FormEvent } from "react";
import { Check, Plus } from "lucide-react";
import { api, revisionHeaders } from "../api";
import { useNetwork } from "../console/useNetwork";
import { useNotify } from "../console/useOperations";
import { EndpointSelect, greOuterIpOptionsFromNode } from "../EndpointFields";
import { Field, FormSection } from "../Fields";
import { managedGreCreateFormRule, managedGreFormRule, manualGreFormRule } from "../formRules";
import { prepareForm } from "../formValidation";
import { assertGreCapability, greOuterDefaults, managedGrePayload, manualGrePayload, supportsGre } from "../greForms";
import { connectionEndpointByRole, greProtocolString } from "../networkOverview";
import type { ConnectionEndpointItem, ConnectionItem, NodeItem } from "../types";

type Props = {
  node: NodeItem;
  managed: boolean;
  connection?: ConnectionItem;
  busy: boolean;
  run: (action: () => Promise<void>) => void;
  saved: (item: ConnectionItem) => void;
};

type GreFields = {
  local: ConnectionEndpointItem | null;
  peer: ConnectionEndpointItem | null;
  peerId: number | null;
  managed: boolean;
  disabled: boolean;
};

function OuterFields({ local, peer, managed, disabled, node, peerNode }: GreFields & { node: NodeItem; peerNode?: NodeItem }) {
  const defaults = greOuterDefaults(local, peer);
  const localIps = greOuterIpOptionsFromNode(node, defaults.localAddress);
  const peerIps = greOuterIpOptionsFromNode(peerNode ?? null, defaults.peerAddress);
  const localAddress = defaults.localAddress || localIps[0]?.value || "";
  const peerAddress = defaults.peerAddress || peerIps[0]?.value || "";
  const advanced = [
    ["local_bind_ip", "本端实际绑定 IP", "本端网卡实际使用的源地址，留空使用本端对外地址。", localIps, localAddress],
    ["local_remote_ip", "本端实际连接 IP", "本端发送报文时的目标地址，留空使用对端对外地址。", peerIps, peerAddress],
    ["peer_bind_ip", "对端实际绑定 IP", "对端网卡实际使用的源地址，留空使用对端对外地址。", peerIps, peerAddress],
    ["peer_remote_ip", "对端实际连接 IP", "对端发送报文时的目标地址，留空使用本端对外地址。", localIps, localAddress],
  ] as const;
  return (
    <FormSection title="外层地址" hint="双方外层地址须同为 IPv4 或同为 IPv6。IPv6 链路本地地址可带出口网卡，例如 fe80::1%ens19。">
      <Field label={managed ? "本端对外地址" : "本端外层地址"} requiredMark
        hint={managed ? "对端连接本节点时使用的目标 IP，可填写公网 EIP。" : "本端网卡的真实源 IP，公网 EIP 不在网卡上时填写对应内网地址。"}>
        <EndpointSelect name={managed ? "local_outer_ip" : "outer_local_ip"} defaultValue={localAddress}
          placeholder="203.0.113.10" options={localIps} disabled={disabled} />
      </Field>
      <Field label={managed ? "对端对外地址" : "对端外层地址"} requiredMark hint="本端发送 GRE 报文时使用的目标 IP。">
        {managed
          ? <EndpointSelect key={peerNode?.id} name="peer_outer_ip" defaultValue={peerAddress}
              placeholder="198.51.100.20" options={peerIps} disabled={disabled || !peerNode} />
          : <input name="outer_remote_ip" defaultValue={peerAddress} placeholder="198.51.100.20" required disabled={disabled} />}
      </Field>
      {managed && <details className="advancedDetails wideField" open={advanced.some(([key]) => !!defaults[key])}>
        <summary>云 NAT/EIP 高级映射</summary>
        <div className="advancedGrid">
          {advanced.map(([name, label, hint, options, placeholder]) => (
            <Field key={name} label={label} hint={hint}>
              <EndpointSelect name={name} key={name === "local_bind_ip" ? node.id : peerNode?.id}
                options={options} defaultValue={defaults[name]} placeholder={placeholder || "可选"}
                disabled={disabled || (name !== "local_bind_ip" && !peerNode)} />
            </Field>
          ))}
        </div>
      </details>}
    </FormSection>
  );
}

function TunnelFields({ local, peer, peerId, managed, disabled }: GreFields) {
  const addresses = local?.protocol_config.peer_tunnel_ips;
  const peerAddresses = peer?.tunnel_ips ?? (Array.isArray(addresses) ? addresses.map(String) : []);
  return (
    <FormSection title="隧道地址与路由" hint="虚拟接口地址和路由使用 CIDR 格式，多个网段用逗号或换行分隔。">
      <Field label="本端隧道地址">
        <textarea name={managed ? "local_tunnel_ips" : "tunnel_ips"} rows={2} placeholder="10.42.8.1/30, fd42::1/64"
          defaultValue={local?.tunnel_ips.join(", ")} required disabled={disabled} />
      </Field>
      <Field key={"tunnel-" + peerId} label="对端隧道地址" hint={managed ? undefined : "仅用于展示和建议监测目标，不会在本机添加。"}>
        <textarea name="peer_tunnel_ips" rows={2} placeholder="10.42.8.2/30, fd42::2/64"
          defaultValue={peerAddresses.join(", ")} required={managed} disabled={disabled} />
      </Field>
      <Field key={"local-routes-" + peerId} label={managed ? "本端经隧道路由" : "经隧道路由"} hint="本端通过 GRE 访问的对端网段。" wide={!managed}>
        <textarea name={managed ? "local_routes" : "routes"} rows={2} placeholder="10.77.0.0/24, fd77::/64"
          defaultValue={local?.routes.join(", ")} disabled={disabled} />
      </Field>
      {managed && <Field key={"peer-routes-" + peerId} label="对端经隧道路由" hint="对端通过 GRE 访问的本端网段。">
        <textarea name="peer_routes" rows={2} placeholder="10.88.0.0/24, fd88::/64" defaultValue={peer?.routes.join(", ")} disabled={disabled} />
      </Field>}
    </FormSection>
  );
}

function GreOptions({ local, peerId, disabled }: Pick<GreFields, "local" | "peerId" | "disabled">) {
  const values = local?.protocol_config;
  const limit = typeof values?.encaplimit === "number" ? values.encaplimit : null;
  const [limited, setLimited] = useState(limit !== null);
  return (
    <FormSection title="高级" hint="GRE Key 用于匹配隧道，双方须保持一致，不提供加密或身份认证。">
      <Field label="MTU" hint="留空时 IPv4 外层默认 1476，IPv6 外层默认 1456。">
        <input name="mtu" defaultValue={local?.mtu ?? ""} inputMode="numeric" placeholder="自动" disabled={disabled} />
      </Field>
      <Field key={peerId} label="GRE Key" hint="可选的 32 位无符号整数。">
        <input name="gre_key" defaultValue={greProtocolString(local, "key")} inputMode="numeric" disabled={disabled} />
      </Field>
      <Field label="TTL" hint="外层报文最大跳数，留空使用系统默认值。">
        <input name="ttl" defaultValue={typeof values?.ttl === "number" ? values.ttl : ""} inputMode="numeric" disabled={disabled} />
      </Field>
      <label className="checkField">
        <input name="pmtudisc" type="checkbox" defaultChecked={values?.pmtudisc !== false} disabled={disabled} />
        <span>启用路径 MTU 探测（推荐）</span>
      </label>
      <label className="checkField">
        <input name="encaplimit_enabled" type="checkbox" checked={limited} disabled={disabled}
          onChange={(event) => setLimited(event.currentTarget.checked)} />
        <span>限制 IPv6 嵌套封装层数</span>
      </label>
      <Field label="IPv6 封装限制" hint="只适用于 GRE over IPv6。关闭后不添加封装限制。">
        <input name="encaplimit" defaultValue={limit ?? 4} inputMode="numeric" disabled={disabled || !limited} />
      </Field>
    </FormSection>
  );
}

/** 创建与编辑共享外层映射、路由和协议选项。双端编辑始终按 API 的 local/peer 角色提交。 */
export function GreForm({ node, managed, connection, busy, run, saved }: Props) {
  const { nodes } = useNetwork();
  const notify = useNotify();
  const local = connectionEndpointByRole(connection ?? null, "local");
  const peer = connectionEndpointByRole(connection ?? null, "peer");
  const [peerId, setPeerId] = useState<number | null>(peer?.node_id ?? null);
  const peerNode = nodes.find((item) => item.id === peerId);
  const peers = nodes.filter((item) => item.id !== node.id && supportsGre(item));
  const disabled = busy || !supportsGre(node) || (!!connection && managed && !supportsGre(peerNode));
  const fields = { local, peer, peerId, managed, disabled };
  const scope = managed ? "双方" : "本端";

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const rule = !managed ? manualGreFormRule : connection ? managedGreFormRule : managedGreCreateFormRule;
    const values = prepareForm(form, rule, notify);
    if (!values) return;
    run(async () => {
      if (disabled || (managed && (!peerNode || !supportsGre(peerNode)))) throw new Error("请选择在线且支持 GRE 的节点。");
      const payload = managed ? managedGrePayload(values) : manualGrePayload(values);
      const involved = managed && peerNode ? [node, peerNode] : [node];
      assertGreCapability(involved, "local_outer_ip" in payload ? payload.local_outer_ip : payload.outer_local_ip);
      const path = connection
        ? "/api/connections/" + encodeURIComponent(connection.connection_ref) + (managed ? "" : "/manual")
        : `/api/nodes/${node.id}/connections/${managed ? "managed" : "manual"}`;
      const result = await api<ConnectionItem>(path, {
        method: connection ? "PATCH" : "POST",
        headers: revisionHeaders(connection?.revision),
        body: JSON.stringify(managed && !connection ? { ...payload, protocol_type: "gre", peer_node_id: peerId } : payload),
      });
      if (form.isConnected) {
        const consent = form.elements.namedItem("risk_accepted");
        if (consent instanceof HTMLInputElement) consent.checked = false;
        saved(result);
      }
    });
  }

  return (
    <form className="gridForm describedForm" onSubmit={submit}>
      <FormSection title="接口" hint={managed ? "双方接口名最多 15 个字符，支持字母、数字、下划线和连字符。" : "只在当前节点部署，外部对端需自行配置。"}>
        {managed && !connection && <Field label="对端节点" hint="仅显示在线且支持 GRE 的节点。切换会清空对端设置、双方路由、GRE Key 和风险确认。" wide>
          <select name="peer_node_id" required disabled={disabled} value={peerId ?? ""}
            onChange={(event) => setPeerId(Number(event.currentTarget.value) || null)}>
            <option value="">选择节点</option>
            {peers.map((item) => <option key={item.id} value={item.id}>{item.name}</option>)}
          </select>
        </Field>}
        <Field label="本端接口名称" hint={node.name}>
          <input name={managed ? "local_interface_name" : "interface_name"} required defaultValue={local?.interface_name}
            placeholder="gre_a" disabled={disabled} />
        </Field>
        <Field key={peerId} label="对端接口名称" hint={managed ? peerNode?.name : "可选，仅记录对端名称。"}>
          <input name="peer_interface_name" required={managed} defaultValue={peer?.interface_name ?? greProtocolString(local, "peer_interface_name")}
            placeholder="gre_b" disabled={disabled} />
        </Field>
      </FormSection>
      <OuterFields {...fields} node={node} peerNode={peerNode} />
      <TunnelFields {...fields} />
      <GreOptions local={local} peerId={peerId} disabled={disabled} />
      <label key={peerId} className="checkField wideField dangerCheck">
        <input name="risk_accepted" type="checkbox" required disabled={disabled} />
        <span>我已确认 GRE 不加密，底层网络允许 GRE（协议或下一头部 47）。普通 IPv4 NAT 通常不可用，IPv6 需端到端可达。</span>
      </label>
      <button type="submit" disabled={busy || disabled || (managed && !supportsGre(peerNode))}>
        {connection ? <Check size={16} /> : <Plus size={16} />}
        {busy ? "提交中…" : connection ? `保存并下发${scope}配置` : `创建并启动${managed ? "" : "本端"} GRE`}
      </button>
    </form>
  );
}
