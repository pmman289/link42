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
  return { dirty, track, reset: () => setDirty(clean) };
}

type Props = Pick<ReturnType<typeof useManualEdits>, "dirty" | "track"> & {
  config: ConfigItem;
  peer: PeerItem | null;
  online: boolean;
  busy: boolean;
  savingLocal: boolean;
  savingPeer: boolean;
  onSaveLocal: FormEventHandler<HTMLFormElement>;
  onSavePeer: FormEventHandler<HTMLFormElement>;
};

export default function ManualWireGuardEditor({
  config, peer, online, busy, savingLocal, savingPeer, onSaveLocal, onSavePeer, dirty, track,
}: Props) {
  return (
    <>
      <section data-jump="本端接口" className="modalSection">
        <p className="formNotice">本端与对端分别保存。保存后，请在“部署与连接”中预览差异并确认下发。</p>
        <h3>本端接口{dirty.local && <small className="editMark">未保存</small>}</h3>
        <form
          onChange={(event) => track("local", event.currentTarget)}
          onSubmit={onSaveLocal}
          className="gridForm describedForm"
        >
          <Field label="接口名称" hint="当前节点上的 WireGuard 接口名，例如 wg0；修改名称后会在下次部署时清理旧接口。">
            <input name="name" placeholder="wg0" defaultValue={config.name} required disabled={!online} />
          </Field>
          <Field label="本端隧道地址" hint="分配给当前 WireGuard 接口的虚拟 IP，例如 10.42.0.1/32 或 fd42::1/64；多个地址用逗号分隔。">
            <input name="tunnel_ips" placeholder="10.42.0.1/24" defaultValue={config.tunnel_ips.join(", ")} disabled={!online} />
          </Field>
          <Field label="监听端口" hint="当前节点接收 WireGuard 报文的本机 UDP 端口；仅主动连接对端时可以留空。">
            <input name="listen_port" placeholder="51820" defaultValue={config.listen_port || ""} disabled={!online} />
          </Field>
          <Field label="MTU" hint="WireGuard 接口的最大报文大小；通常使用 1420，出现分片或使用中间层时再降低。">
            <input name="mtu" placeholder="1420" defaultValue={config.mtu || 1420} disabled={!online} />
          </Field>
          <RouteModeField defaultValue={config.table_name || ""} disabled={!online} />
          <Field label="本端公钥" hint="当前接口的 WireGuard 公钥，44 位 base64；通常由私钥计算，不要填写对端公钥。">
            <input name="public_key" placeholder="粘贴本端公钥" defaultValue={config.public_key || ""} disabled={!online} />
          </Field>
          <Field label="本端私钥" hint={config.has_private_key ? "当前私钥已保存；留空保持不变，填写新值会替换原私钥。" : "当前尚未保存私钥；接口启动前需要提供有效私钥。"} wide>
            <input type="password" autoComplete="new-password" name="private_key" placeholder={config.has_private_key ? "留空保持现有私钥" : "粘贴本端私钥"} disabled={!online} />
          </Field>
          <label className="checkField wideField">
            <input name="clear_private_key" type="checkbox" disabled={!online || !config.has_private_key} />
            <span>清除已保存的本端私钥</span>
          </label>
          <Field label="接口高级配置" hint="可选；追加到本端 [Interface] 区块，例如 PostUp、PostDown。内容错误可能导致接口启动失败。" wide>
            <textarea name="interface_custom_config" placeholder="PostUp = ..." defaultValue={config.interface_custom_config || ""} disabled={!online} />
          </Field>
          <button type="submit" disabled={!online || busy}>
            <Check size={16} /> {savingLocal ? "保存中" : "保存配置修改"}
          </button>
        </form>
      </section>

      <section data-jump="对端配置" className="modalSection">
        <h3>对端配置{dirty.peer && <small className="editMark">未保存</small>}</h3>
        <form
          onChange={(event) => track("peer", event.currentTarget)}
          onSubmit={onSavePeer}
          className="gridForm describedForm"
        >
          <Field label="对端名称" hint="只用于在面板中识别这个对端，不会写入 WireGuard 配置。">
            <input name="name" placeholder="对端名称" defaultValue={peer?.name || ""} disabled={!online} />
          </Field>
          <Field label="对端公钥" hint="对端 WireGuard 接口的公钥，44 位 base64；每个配置只能有一个对端。">
            <input name="public_key" placeholder="粘贴对端公钥" defaultValue={peer?.public_key || ""} required disabled={!online} />
          </Field>
          <Field label="预共享密钥" hint={peer?.has_preshared_key ? "当前密钥已保存；留空保持不变，填写新值会替换原密钥。" : "可选；双方 Peer 必须填写相同的 44 位预共享密钥。"}>
            <input type="password" autoComplete="new-password" name="preshared_key" placeholder={peer?.has_preshared_key ? "留空保持现有密钥" : "粘贴预共享密钥"} disabled={!online} />
          </Field>
          <label className="checkField wideField">
            <input name="clear_preshared_key" type="checkbox" disabled={!online || !peer?.has_preshared_key} />
            <span>清除已保存的预共享密钥</span>
          </label>
          <Field label="经对端路由" hint="指定哪些目标地址通过这个对端发送（WireGuard AllowedIPs）；多个 CIDR 用逗号分隔。">
            <input name="allowed_ips" placeholder="10.42.0.2/32" defaultValue={peer?.allowed_ips.join(", ") || ""} disabled={!online} />
          </Field>
          <Field label="对端入口地址" hint="当前节点主动连接对端时使用的 IP 或域名；由对端主动连接本机时可以留空。">
            <input name="endpoint_host" placeholder="203.0.113.20" defaultValue={peer?.endpoint_host || ""} disabled={!online} />
          </Field>
          <Field label="对端入口端口" hint="对端 WireGuard 实际监听的 UDP 端口；填写入口地址时必须同时填写。">
            <input name="endpoint_port" placeholder="51820" defaultValue={peer?.endpoint_port || ""} disabled={!online} />
          </Field>
          <Field label="保活间隔" hint="当前节点定期向对端发送保活包的秒数；穿越 NAT 时常用 25，直连环境可留空。">
            <input name="persistent_keepalive" placeholder="25" defaultValue={peer?.persistent_keepalive ?? ""} disabled={!online} />
          </Field>
          <Field label="对端高级配置" hint="可选；追加到本端配置的 [Peer] 区块。内容错误可能导致接口启动失败。" wide>
            <textarea name="peer_custom_config" placeholder="自定义对端配置行" defaultValue={peer?.peer_custom_config || ""} disabled={!online} />
          </Field>
          <button type="submit" disabled={!online || busy}>
            <Check size={16} /> {savingPeer ? "保存中" : "保存唯一对端"}
          </button>
        </form>
        <div className="peerList">
          {peer ? (
            <div className="peer">
              <strong>{peer.name || peer.public_key.slice(0, 12)}</strong>
              <span>{peer.allowed_ips.join(", ") || "未配置允许路由"}</span>
            </div>
          ) : (
            <div className="empty">尚未设置对端。每个 WireGuard 配置需要且只能有一个对端。</div>
          )}
        </div>
      </section>
    </>
  );
}
