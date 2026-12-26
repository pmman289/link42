import { useState, type ChangeEvent } from "react";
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
  scope: { local: string; peer: string; pair: string; portRevision: number };
};

const sides = ["local", "peer"] as const;
const labels = { local: "本端", peer: "对端" };

type DraftFieldProps = {
  label: string;
  name: string;
  hint?: string;
  initial?: number | string | null;
  placeholder: string;
  inputMode?: "numeric";
  multiline?: boolean;
  disabled: boolean;
  required?: boolean;
  readOnly?: boolean;
};

/** 未碰过的字段跟随导入详情。用户输入过的值（包括显式留空）只随所属节点或接口切换。 */
function DraftField({ label, hint, initial, multiline, ...props }: DraftFieldProps) {
  const [edited, setEdited] = useState<string>();
  const value = edited ?? initial ?? "";
  const onChange = (event: ChangeEvent<HTMLInputElement | HTMLTextAreaElement>) => setEdited(event.currentTarget.value);
  return <Field label={label} hint={hint} wide={multiline}>
    {multiline
      ? <textarea {...props} value={value} onChange={onChange} />
      : <input {...props} value={value} onChange={onChange} />}
  </Field>;
}

export function EndpointFields({ draft, middleware, disabled, editing, scope }: Props) {
  const active = activeMiddleware(middleware);
  const mimic = active === "mimic";
  const proxy = active === "udp2raw";
  return <>
    <FormSection title="接口与隧道地址" hint="为双方虚拟接口分别填写名称和隧道地址。接口名最多 15 个字符。">
      {sides.map((side) => <DraftField key={scope[side]} label={labels[side] + "接口名称"} hint={draft[side].node?.name}
        name={side + "_interface_name"} placeholder={"wg-node-" + (side === "local" ? "a" : "b")}
        initial={draft[side].config?.name} required disabled={disabled} />)}
      {sides.map((side) => <DraftField key={scope[side]} label={labels[side] + "隧道地址"}
        hint="使用 CIDR 格式，多个地址用逗号分隔。" name={side + "_tunnel_ips"}
        placeholder={side === "local" ? "10.42.0.1/32, fd42::1/64" : "10.42.0.2/32, fd42::2/64"}
        initial={draft[side].config?.tunnel_ips.join(", ")} required disabled={disabled} />)}
      {sides.map((side) => {
        const server = proxy && middleware.serverSide === side;
        const hint = mimic ? "mimic 需要双方固定 WireGuard 监听端口。"
          : server ? "服务端必须监听此端口。UDP 模式下须与 udp2raw 会话端口不同。"
          : proxy ? "客户端通常无需固定 WireGuard 监听端口。"
          : "另一端有完整入口时，本端可留空，仅主动连接。";
        const port = draft[side].config?.listen_port;
        return <DraftField key={scope[side] + "-" + scope.portRevision} label={labels[side] + "监听端口"} hint={hint}
          name={side + "_listen_port"} placeholder={active === "none" ? "可自动分配" : "51820"} inputMode="numeric"
          initial={port} required={mimic || server} disabled={disabled} />;
      })}
      {active === "none" && <p className="formNotice wideField">
        直连至少需要一个入口地址。如果没有任何入口配好端口，主控会为有地址的节点自动分配 UDP 监听端口。请在防火墙放行实际端口。
      </p>}
    </FormSection>
    <FormSection title="连接地址与路由" hint="入口地址由另一端主动连接时使用，无法拨入的一侧可以留空。">
      {sides.map((side) => {
        const end = draft[side];
        const options = endpointOptionsFrom(end.imported, end.addresses, editing ? end.host : undefined);
        return <Field key={side === "local" ? scope.local : scope.pair} label={labels[side] + "入口地址"} requiredMark={mimic && !disabled}
          hint={"选择或输入其他节点访问" + (end.node?.name || labels[side]) + "时使用的 IP 或域名。"}>
          <EndpointSelect retainDraft name={side + "_endpoint_host"} defaultValue={end.host}
            placeholder={end.addresses[0] || "选择或输入入口地址"} options={options} disabled={disabled} locked={proxy} />
        </Field>;
      })}
      {sides.map((side) => <DraftField key={side === "local" ? scope.local : scope.pair} label={labels[side] + "入口端口"}
        hint="对外映射的 UDP 端口，留空使用对应监听端口。启用 udp2raw 后由中间层接管。"
        name={side + "_endpoint_port"} placeholder="跟随监听端口"
        initial={draft[side].port} inputMode="numeric" disabled={disabled} readOnly={proxy} />)}
      {sides.map((side) => <DraftField key={side + scope.pair} label={side === "local" ? "本端经对端路由" : "对端经本端路由"}
        hint={"填写经对方到达的目标网段（AllowedIPs）。" + (editing ? "" : "留空使用对方隧道地址。")}
        name={side + "_allowed_ips"} placeholder={side === "local" ? "10.42.0.2/32, 192.168.20.0/24" : "10.42.0.1/32, 192.168.10.0/24"}
        initial={draft[side].allowed} required={editing} disabled={disabled} />)}
    </FormSection>
  </>;
}

export function SharedLinkFields({ draft, middleware, disabled, editing, scope }: Props) {
  return <>
    <FormSection title="链路参数" hint="这些设置同时用于双方 WireGuard 接口和 Peer。">
      <ManagedMtuField middleware={middleware} disabled={disabled} editing={editing} initial={draft.mtu} />
      <RouteModeField key={scope.pair} defaultValue={draft.table} disabled={disabled} />
      <DraftField label="保活间隔" hint="穿越 NAT 时常用 25 秒，留空或填 0 关闭保活。"
        name="persistent_keepalive" placeholder="25" initial={draft.keepalive} inputMode="numeric" disabled={disabled} />
    </FormSection>
    <FormSection title="高级配置" hint="这些自定义选项分别写入双方的 wg-quick 配置。请检查命令内容后再下发。">
      {sides.map((side) => [
        <DraftField key={scope[side] + "-interface"} label={labels[side] + "接口高级配置"} hint="追加到 [Interface] 区块。"
          name={side + "_interface_custom_config"} initial={draft[side].config?.interface_custom_config}
          placeholder="PostUp = ..." multiline disabled={disabled} />,
        <DraftField key={side + scope.pair + "-peer"} label={labels[side] + " Peer 高级配置"} hint="追加到 [Peer] 区块。"
          name={side + "_peer_custom_config"} initial={draft[side].peer?.peer_custom_config}
          placeholder="自定义对端配置行" multiline disabled={disabled} />,
      ])}
    </FormSection>
  </>;
}
