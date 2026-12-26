import { useState, type FormEventHandler } from "react";
import { Check } from "lucide-react";
import { Field } from "./Fields";
import { RouteModeField } from "./WireGuardFields";
import type { ConfigItem, PeerItem } from "./types";

type Side = "local" | "peer";
const clean = { local: false, peer: false };

/** 保留编辑状态，不在 React 状态中复制密钥。提交期间发生的输入只与刚提交的版本比较。 */
export function useManualEdits() {
  const [dirty, setDirty] = useState(clean);
  const [peerVersion, resetFields] = useState(0);
  function track(side: Side, form: HTMLFormElement, submitted?: FormData) {
    if (!form.isConnected) return;
    const changed = Array.from(form.elements).some((field) => {
      if (field instanceof HTMLInputElement && field.type === "checkbox") {
        return field.checked !== (submitted ? submitted.has(field.name) : field.defaultChecked);
      }
      if (field instanceof HTMLSelectElement) {
        const initial = Array.from(field.options).find((option) => option.defaultSelected);
        return field.value !== (submitted?.get(field.name) ?? initial?.value ?? field.options[0]?.value);
      }
      if (field instanceof HTMLInputElement || field instanceof HTMLTextAreaElement) {
        return field.value !== (submitted?.get(field.name) ?? field.defaultValue);
      }
      return false;
    });
    setDirty((current) => current[side] === changed ? current : { ...current, [side]: changed });
  }
  function discardPeer() {
    resetFields((current) => current + 1);
    setDirty((current) => ({ ...current, peer: false }));
  }
  return { dirty, track, peerVersion, discardPeer };
}

type Props = Pick<ReturnType<typeof useManualEdits>, "dirty" | "track" | "peerVersion"> & {
  config: ConfigItem;
  peer: PeerItem | null;
  online: boolean;
  busy: boolean;
  savingLocal: boolean;
  savingPeer: boolean;
  onSaveLocal: FormEventHandler<HTMLFormElement>;
  onSavePeer: FormEventHandler<HTMLFormElement>;
  onRemovePeer: () => void;
};

type FieldsProps = { online: boolean; config?: ConfigItem; peer?: PeerItem | null };

/** 创建和更新使用相同字段。已保存的密钥只报告存在性，不填回输入框。 */
export function InterfaceFields({ config, online }: FieldsProps) {
  return <>
    <Field label="接口名称" hint="最多 15 个字符。改名后将在下次部署时清理旧接口。">
      <input name="name" placeholder="wg0" defaultValue={config?.name} required disabled={!online} />
    </Field>
    <Field label="本端隧道地址" hint="填写 IPv4 或 IPv6 虚拟地址和前缀，多个地址用逗号分隔。">
      <input name="tunnel_ips" placeholder="10.42.0.1/32, fd42::1/64" defaultValue={config?.tunnel_ips.join(", ")} disabled={!online} />
    </Field>
    <Field label="监听端口" hint="接收 WireGuard 报文的 UDP 端口，仅主动连接时可以留空。">
      <input name="listen_port" placeholder="51820" defaultValue={config?.listen_port ?? ""} inputMode="numeric" disabled={!online} />
    </Field>
    <Field label="MTU" hint="默认 1420，使用 IPv6 隧道地址时至少为 1280。">
      <input name="mtu" placeholder="1420" defaultValue={config?.mtu ?? 1420} inputMode="numeric" disabled={!online} />
    </Field>
    <RouteModeField defaultValue={config ? config.table_name : "off"} disabled={!online} />
    <Field label="DNS" hint="可选，多个 DNS 服务器或搜索域用逗号分隔。请先确认节点支持此项。">
      <input name="dns" defaultValue={config?.dns?.join(", ") ?? ""} placeholder="10.42.0.53" disabled={!online} />
    </Field>
    <Field label="本端公钥" hint="当前接口的 44 位 Base64 公钥。请勿填写对端公钥。">
      <input name="public_key" placeholder="粘贴本端公钥" defaultValue={config?.public_key ?? ""} disabled={!online} />
    </Field>
    <Field label="本端私钥" hint={config?.has_private_key ? "留空保持不变，填写新值会替换原私钥。" : "接口启动前需要提供有效私钥。"}>
      <input type="password" autoComplete="new-password" name="private_key"
        placeholder={config?.has_private_key ? "留空保持现有私钥" : "粘贴本端私钥"} disabled={!online} />
    </Field>
    {config?.has_private_key && <label className="checkField wideField">
      <input name="clear_private_key" type="checkbox" disabled={!online} />
      <span>清除已保存的本端私钥</span>
    </label>}
    <Field label="接口高级配置" hint="追加到本端 [Interface] 区块，例如 PostUp 或 PostDown。错误命令可能导致接口启动失败。" wide>
      <textarea name="interface_custom_config" placeholder="PostUp = ..." defaultValue={config?.interface_custom_config ?? ""} disabled={!online} />
    </Field>
  </>;
}

/** 创建时对端可选，单独编辑时公钥必填。 */
export function PeerFields({ peer, online, create = false }: FieldsProps & { create?: boolean }) {
  const prefix = create ? "peer_" : "";
  return <>
    <Field label="对端名称" hint="仅用于面板显示。">
      <input name={prefix + "name"} maxLength={80} placeholder="对端名称" defaultValue={peer?.name ?? ""} disabled={!online} />
    </Field>
    <Field label="对端公钥" hint="对端接口的 44 位 Base64 公钥。填写其他对端信息时必须提供。">
      <input name={prefix + "public_key"} placeholder="粘贴对端公钥"
        defaultValue={peer?.public_key ?? ""} required={!create} disabled={!online} />
    </Field>
    <Field label="经对端路由" hint="经对端发送的目标网段（AllowedIPs），多个 CIDR 用逗号分隔。">
      <input name={prefix + "allowed_ips"} placeholder="10.42.0.2/32" defaultValue={peer?.allowed_ips.join(", ")} disabled={!online} />
    </Field>
    <Field label="保活间隔" hint="穿越 NAT 时常用 25 秒。填 0 关闭保活。">
      <input name={prefix + "persistent_keepalive"} placeholder="25" inputMode="numeric"
        defaultValue={peer?.persistent_keepalive ?? ""} disabled={!online} />
    </Field>
    <Field label="对端入口地址" hint="主动连接对端的 IP 或域名，由对端发起连接时可以留空。">
      <input name={prefix + "endpoint_host"} placeholder="203.0.113.20" defaultValue={peer?.endpoint_host ?? ""} disabled={!online} />
    </Field>
    <Field label="对端入口端口" hint="填写入口地址时须同时提供目标 UDP 端口。">
      <input name={prefix + "endpoint_port"} placeholder="51820" inputMode="numeric"
        defaultValue={peer?.endpoint_port ?? ""} disabled={!online} />
    </Field>
    <Field label="预共享密钥" wide hint={peer?.has_preshared_key ? "留空保持不变，填写新值会替换原密钥。" : "可选，双方使用相同的 44 位 Base64 预共享密钥。"}>
      <input type="password" autoComplete="new-password" name={prefix + "preshared_key"}
        placeholder={peer?.has_preshared_key ? "留空保持现有密钥" : "粘贴预共享密钥"} disabled={!online} />
    </Field>
    {peer?.has_preshared_key && <label className="checkField wideField">
      <input name="clear_preshared_key" type="checkbox" disabled={!online} />
      <span>清除已保存的预共享密钥</span>
    </label>}
    <Field label="对端高级配置" hint="追加到本端配置的 [Peer] 区块。错误参数可能导致接口启动失败。" wide>
      <textarea name="peer_custom_config" placeholder="自定义对端配置行" defaultValue={peer?.peer_custom_config ?? ""} disabled={!online} />
    </Field>
  </>;
}

export default function ManualWireGuardEditor({
  config, peer, online, busy, savingLocal, savingPeer, onSaveLocal, onSavePeer, onRemovePeer, dirty, track, peerVersion,
}: Props) {
  return <>
    <section data-jump="本端接口" className="modalSection">
      <p className="formNotice">本端与对端分别保存。保存后，请在“部署与连接”中预览差异并确认下发。</p>
      <h3>本端接口{dirty.local && <small className="editMark">未保存</small>}</h3>
      <form onChange={(event) => track("local", event.currentTarget)} onSubmit={onSaveLocal} className="gridForm describedForm">
        <InterfaceFields config={config} online={online} />
        <button type="submit" disabled={!online || busy}><Check size={16} />{savingLocal ? "保存中" : "保存配置修改"}</button>
      </form>
    </section>
    <section data-jump="对端配置" className="modalSection">
      <h3>对端配置{dirty.peer && <small className="editMark">未保存</small>}</h3>
      <form key={peerVersion} onChange={(event) => track("peer", event.currentTarget)} onSubmit={onSavePeer} className="gridForm describedForm">
        <PeerFields peer={peer} online={online} />
        <button type="submit" disabled={!online || busy}><Check size={16} />{savingPeer ? "保存中" : "保存唯一对端"}</button>
      </form>
      <div className="peerList">
        {peer ? <div className="peer">
          <strong>{peer.name || peer.public_key.slice(0, 12)}</strong>
          <span>{peer.allowed_ips.join(", ") || "未配置允许路由"}</span>
          <button type="button" className="danger" disabled={!online || busy} onClick={onRemovePeer}>移除对端</button>
        </div> : <div className="empty">尚未设置对端。部署前须为此配置设置唯一对端。</div>}
      </div>
    </section>
  </>;
}
