import { EndpointSelect, endpointOptionsFrom } from "../EndpointFields";
import { Field, FormSection } from "../Fields";
import { activeMiddleware, type MiddlewareDraft } from "../wireguardForms";
import { ManagedMtuField, RouteModeField } from "../WireGuardFields";
import type { ManagedDraft } from "./managedDraft";

type Props = {
  draft: ManagedDraft;
  middleware: MiddlewareDraft;
  disabled: boolean;
  editing: boolean;
};

const sides = ["local", "peer"] as const;
const labels = { local: "本端", peer: "对端" };

export function EndpointFields({ draft, middleware, disabled, editing }: Props) {
  const active = activeMiddleware(middleware);
  const mimic = active === "mimic";
  const proxy = active === "udp2raw";
  return <>
    <FormSection title="接口与隧道地址" hint="为双方虚拟接口分别填写名称和隧道地址。接口名最多 15 个字符。">
      {sides.map((side) => <Field key={side} label={labels[side] + "接口名称"} hint={draft[side].node?.name}>
        <input name={side + "_interface_name"} placeholder={"wg-node-" + (side === "local" ? "a" : "b")}
          defaultValue={draft[side].config?.name ?? ""} required disabled={disabled} />
      </Field>)}
      {sides.map((side) => <Field key={side} label={labels[side] + "隧道地址"} hint="使用 CIDR 格式，多个地址用逗号分隔。">
        <input name={side + "_tunnel_ips"} placeholder={side === "local" ? "10.42.0.1/32, fd42::1/64" : "10.42.0.2/32, fd42::2/64"}
          defaultValue={draft[side].config?.tunnel_ips.join(", ") ?? ""} required disabled={disabled} />
      </Field>)}
      {sides.map((side) => {
        const server = proxy && middleware.serverSide === side;
        const hint = mimic ? "mimic 需要双方固定 WireGuard 监听端口。"
          : server ? "服务端必须监听此端口。UDP 模式下须与 udp2raw 会话端口不同。"
          : proxy ? "客户端通常无需固定 WireGuard 监听端口。"
          : "留空表示不固定 WireGuard 监听端口。";
        return <Field key={side} label={labels[side] + "监听端口"} hint={hint}>
          <input name={side + "_listen_port"} placeholder={side === "local" ? "51820" : "51821"} inputMode="numeric"
            defaultValue={draft[side].config?.listen_port ?? ""} required={mimic || server} disabled={disabled} />
        </Field>;
      })}
    </FormSection>
    <FormSection title="连接地址与路由" hint="入口地址由另一端主动连接时使用，无法拨入的一侧可以留空。">
      {sides.map((side) => {
        const end = draft[side];
        const options = endpointOptionsFrom(end.imported, end.addresses, editing ? end.host : undefined);
        return <Field key={side} label={labels[side] + "入口地址"} requiredMark={mimic && !disabled}
          hint={"选择或输入其他节点访问" + (end.node?.name || labels[side]) + "时使用的 IP 或域名。"}>
          <EndpointSelect key={end.node?.id} name={side + "_endpoint_host"} defaultValue={end.host}
            placeholder={end.addresses[0] || "选择或输入入口地址"} options={options} disabled={disabled} locked={proxy} />
        </Field>;
      })}
      {sides.map((side) => <Field key={side} label={labels[side] + "入口端口"}
        hint="对外映射的 UDP 端口，留空使用对应监听端口。启用 udp2raw 后由中间层接管。">
        <input name={side + "_endpoint_port"} placeholder={side === "local" ? "51820" : "51821"}
          defaultValue={draft[side].port} inputMode="numeric" disabled={disabled} readOnly={proxy} />
      </Field>)}
      {sides.map((side) => <Field key={side} label={side === "local" ? "本端经对端路由" : "对端经本端路由"}
        hint={"填写经对方到达的目标网段（AllowedIPs）。" + (editing ? "" : "留空使用对方隧道地址。")}>
        <input name={side + "_allowed_ips"} placeholder={side === "local" ? "10.42.0.2/32, 192.168.20.0/24" : "10.42.0.1/32, 192.168.10.0/24"}
          defaultValue={draft[side].allowed} required={editing} disabled={disabled} />
      </Field>)}
    </FormSection>
  </>;
}

export function SharedLinkFields({ draft, middleware, disabled, editing }: Props) {
  return <>
    <FormSection title="链路参数" hint="这些设置同时用于双方 WireGuard 接口和 Peer。">
      <ManagedMtuField middleware={middleware} disabled={disabled} editing={editing} initial={draft.mtu} />
      <RouteModeField defaultValue={draft.table} disabled={disabled} />
      <Field label="保活间隔" hint="穿越 NAT 时常用 25 秒，留空或填 0 关闭保活。">
        <input name="persistent_keepalive" placeholder="25" defaultValue={draft.keepalive} inputMode="numeric" disabled={disabled} />
      </Field>
    </FormSection>
    <FormSection title="高级配置" hint="这些自定义选项分别写入双方的 wg-quick 配置。请检查命令内容后再下发。">
      {sides.map((side) => [
        <Field key={side + "-interface"} label={labels[side] + "接口高级配置"} hint="追加到 [Interface] 区块。" wide>
          <textarea name={side + "_interface_custom_config"} defaultValue={draft[side].config?.interface_custom_config ?? ""}
            placeholder="PostUp = ..." disabled={disabled} />
        </Field>,
        <Field key={side + "-peer"} label={labels[side] + " Peer 高级配置"} hint="追加到 [Peer] 区块。" wide>
          <textarea name={side + "_peer_custom_config"} defaultValue={draft[side].peer?.peer_custom_config ?? ""}
            placeholder="自定义对端配置行" disabled={disabled} />
        </Field>,
      ])}
    </FormSection>
  </>;
}
