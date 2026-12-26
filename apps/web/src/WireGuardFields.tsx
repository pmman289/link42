import { useState } from "react";
import { Field, FormSection } from "./Fields";
import { uniqueList } from "./formValues";
import { suggestedManagedMtu, type MiddlewareDraft } from "./wireguardForms";
import type { MiddlewareConfig, MimicMiddleware, NodeItem, Udp2RawMiddleware } from "./types";

type MiddlewareProps = {
  value: MiddlewareDraft;
  change: (draft: MiddlewareDraft) => void;
  defaults?: MiddlewareConfig | null;
  localNode: NodeItem;
  peerNode: NodeItem | null;
  disabled: boolean;
};

export function MiddlewareFields({ value, change, defaults, localNode, peerNode, disabled }: MiddlewareProps) {
  const enable = (enabled: boolean) => change({ ...value, enabled });
  return (
    <>
      <section className="formSection wideField middlewareChoice" data-jump="中间层">
        <div className="formSectionHeader">
          <h3>连接中间层</h3>
          <p>普通直连无需启用。中间层会改变 WireGuard 报文的传输方式。</p>
        </div>
        <Field label="中间层类型" hint="udp2raw 支持 FakeTCP、UDP 和 ICMP。mimic 需要双方安装插件，运行内核版本高于 6.1 的非 OpenWrt Linux。">
          <select value={value.type} disabled={disabled} onChange={(event) => {
            const type = event.currentTarget.value as MiddlewareDraft["type"];
            change({ ...value, type, enabled: type !== "none" });
          }}>
            <option value="none">不使用中间层</option>
            <option value="udp2raw">udp2raw</option>
            <option value="mimic">mimic</option>
          </select>
        </Field>
      </section>
      {value.type === "udp2raw" && (
        <Udp2RawFields enabled={value.enabled} serverSide={value.serverSide} disabled={disabled}
          defaults={defaults?.type === "udp2raw" ? defaults : null}
          onEnabledChange={enable} onServerSideChange={(serverSide) => change({ ...value, serverSide })} />
      )}
      {value.type === "mimic" && (
        <MimicFields enabled={value.enabled} localNode={localNode} peerNode={peerNode} disabled={disabled}
          defaults={defaults?.type === "mimic" ? defaults : null} onEnabledChange={enable} />
      )}
    </>
  );
}

export function ManagedMtuField({ middleware, initial, editing = false, disabled }: {
  middleware: MiddlewareDraft;
  initial: number;
  editing?: boolean;
  disabled: boolean;
}) {
  const [custom, setCustom] = useState<string | null>(null);
  const suggested = suggestedManagedMtu(middleware, initial);
  const hint = middleware.enabled && middleware.type !== "none"
    ? `使用 ${middleware.type} 时建议设置为 ${suggested}。切换中间层会保留手动填写的值。`
    : "双方链路共用此 MTU，留空时使用 1420。";
  return (
    <Field label="MTU" hint={hint}>
      <input name="mtu" placeholder="1420" inputMode="numeric" disabled={disabled}
        value={custom ?? String(editing ? initial : suggested)} onChange={(event) => setCustom(event.currentTarget.value)} />
    </Field>
  );
}

// 渲染 mimic 中间层配置字段。
function MimicFields({
  enabled,
  defaults,
  localNode,
  peerNode,
  disabled,
  onEnabledChange,
}: {
  enabled: boolean;
  defaults?: Partial<MimicMiddleware> | null;
  localNode?: NodeItem | null;
  peerNode?: NodeItem | null;
  disabled?: boolean;
  onEnabledChange: (value: boolean) => void;
}) {
  const localInterfaces = interfaceOptions(localNode, defaults?.local_bind_interface);
  const peerInterfaces = interfaceOptions(peerNode, defaults?.peer_bind_interface);
  return (
    <FormSection
      title="mimic 透明中间层"
      hint="mimic 在 Linux 网卡层透明处理 WireGuard UDP 流量，不修改入口地址；需要非 OpenWrt、kernel > 6.1 且节点已安装 mimic。"
      tone="middleware"
    >
      <label className="checkField wideField">
        <input
          name="mimic_enabled"
          type="checkbox"
          checked={enabled}
          disabled={disabled}
          onChange={(event) => onEnabledChange(event.currentTarget.checked)}
        />
        <input type="hidden" name="mimic_enabled_state" value={enabled ? "on" : ""} disabled={disabled} />
        <span>启用 mimic</span>
      </label>
      <fieldset className="formSectionGrid wideField middlewareInputs" disabled={!enabled} hidden={!enabled}>
        <Field label="本端出口网卡" hint="选择本端用于收发这条连接外层流量的物理网卡，例如 eth0；不要选择 WireGuard 接口。">
          <select name="mimic_local_bind_interface" defaultValue={defaults?.local_bind_interface || localInterfaces[0] || ""} required disabled={disabled}>
            <option value="">请选择网卡</option>
            {localInterfaces.map((name) => <option key={name} value={name}>{name}</option>)}
          </select>
        </Field>
        <Field label="对端出口网卡" hint="选择对端用于收发这条连接外层流量的物理网卡，例如 eth0；不要选择 WireGuard 接口。">
          <select name="mimic_peer_bind_interface" defaultValue={defaults?.peer_bind_interface || peerInterfaces[0] || ""} required disabled={disabled}>
            <option value="">请选择网卡</option>
            {peerInterfaces.map((name) => <option key={name} value={name}>{name}</option>)}
          </select>
        </Field>
        <Field label="XDP 模式" hint="不确定时选择 skb，兼容性最好；只有确认网卡驱动支持原生 XDP 时才选择 native。">
          <select name="mimic_xdp_mode" defaultValue={defaults?.xdp_mode || "skb"} disabled={disabled}>
            <option value="skb">skb</option>
            <option value="auto">auto</option>
            <option value="native">native</option>
          </select>
        </Field>
        <Field label="链路类型" hint="普通以太网网卡使用 eth。无链路层头的接口可选 none。">
          <select name="mimic_link_type" defaultValue={defaults?.link_type || "eth"} disabled={disabled}>
            <option value="eth">eth</option>
            <option value="none">none</option>
          </select>
        </Field>
        <Field label="握手间隔" hint="控制 mimic 重新发送握手的间隔；通常留空使用默认值。">
          <input name="mimic_handshake_interval" defaultValue={defaults?.handshake_interval ?? ""} inputMode="numeric" disabled={disabled} />
        </Field>
        <Field label="保活时间" hint="控制空闲连接发送保活的间隔；通常留空使用默认值。">
          <input name="mimic_keepalive_interval" defaultValue={defaults?.keepalive_interval ?? ""} inputMode="numeric" disabled={disabled} />
        </Field>
        <Field label="填充长度" hint="在报文中增加 0-16 字节填充；没有兼容需求时留空。">
          <input name="mimic_padding" defaultValue={defaults?.padding ?? ""} inputMode="numeric" disabled={disabled} />
        </Field>
        <div className="formNotice wideField">
          mimic 不会把入口地址改为 127.0.0.1；请保持上方双方入口地址为真实可达地址，并确认防火墙放行对应 WireGuard 端口。
        </div>
      </fieldset>
    </FormSection>
  );
}

// 从节点平台信息中读取可绑定的普通网卡列表。
function interfaceOptions(node?: NodeItem | null, current?: string | null): string[] {
  const platform = node?.agent_platform || {};
  const values = platform.network_interfaces;
  const names = Array.isArray(values) ? values.filter((item): item is string => typeof item === "string") : [];
  return uniqueList([current || "", ...names]);
}

// 渲染 WireGuard 路由模式选择器。
export function RouteModeField({
  defaultValue = "off",
  disabled,
}: {
  defaultValue?: string | null;
  disabled?: boolean;
}) {
  return (
    <Field label="自动路由" hint="开启后根据“经对端路由”写入系统路由。关闭时由用户或路由协议维护。">
      <select name="table_name" defaultValue={defaultValue ?? ""} disabled={disabled}>
        {defaultValue && defaultValue !== "off" && <option value={defaultValue}>保留当前路由表（{defaultValue}）</option>}
        <option value="">自动生成路由</option>
        <option value="off">不自动生成路由（手动或由路由协议维护）</option>
      </select>
    </Field>
  );
}

// 渲染 udp2raw 中间层配置字段。
function Udp2RawFields({
  enabled,
  serverSide,
  defaults,
  disabled,
  onEnabledChange,
  onServerSideChange,
}: {
  enabled: boolean;
  serverSide: "local" | "peer";
  defaults?: Partial<Udp2RawMiddleware> | null;
  disabled?: boolean;
  onEnabledChange: (value: boolean) => void;
  onServerSideChange: (value: "local" | "peer") => void;
}) {
  // 自动转发在提交时读取表单的最新监听端口。换到另一侧时不能沿用旧服务端的显式转发值。
  const forwardPortDefault = defaults?.server_side === serverSide ? defaults.server_forward_port ?? "" : "";
  const [rawMode, setRawMode] = useState(defaults?.raw_mode || "faketcp");

  return (
    <FormSection
      title="udp2raw 连接中间层"
      hint="客户端监听本机 UDP 并封装发往服务端；服务端收到后解包，再转发到本机 WireGuard UDP 端口。"
      tone="middleware"
    >
      <label className="checkField wideField">
        <input
          name="udp2raw_enabled"
          type="checkbox"
          checked={enabled}
          disabled={disabled}
          onChange={(event) => onEnabledChange(event.currentTarget.checked)}
        />
        <input type="hidden" name="udp2raw_enabled_state" value={enabled ? "on" : ""} disabled={disabled} />
        <span>启用 udp2raw</span>
      </label>
      <fieldset className="formSectionGrid wideField middlewareInputs" disabled={!enabled} hidden={!enabled}>
        <Field label="服务端所在节点" hint="选择哪一端接收中间层连接。服务端侧 WireGuard 必须监听端口，客户端侧通常不需要 WireGuard 监听端口。">
          <select
            name="udp2raw_server_side"
            value={serverSide}
            disabled={disabled}
            onChange={(event) => onServerSideChange(event.currentTarget.value as "local" | "peer")}
          >
            <option value="peer">对端运行 udp2raw 服务端，本端运行客户端</option>
            <option value="local">本端运行 udp2raw 服务端，对端运行客户端</option>
          </select>
        </Field>
        <Field label="客户端连接服务端 IP" hint="填写客户端实际能够访问到的服务端地址，例如公网 IP；只支持 IP，不支持域名。">
          <input name="udp2raw_server_connect_host" defaultValue={defaults?.server_connect_host || ""} placeholder="203.0.113.20" required={enabled} disabled={disabled} />
        </Field>
        <Field label="服务端监听地址" hint="一般保持 0.0.0.0。服务端使用公网 NAT/EIP 时，应填写机器网卡上的实际本地 IP，而不是不在网卡上的公网地址。">
          <input name="udp2raw_server_listen_host" defaultValue={defaults?.server_listen_host || "0.0.0.0"} required={enabled} disabled={disabled} />
        </Field>
        <Field
          label="服务端会话端口"
          hint={rawMode === "icmp"
            ? "ICMP 没有传输层端口。udp2raw 仍需要此值来绑定本地会话，双方自动使用相同值。"
            : rawMode === "udp"
              ? "客户端使用此 UDP 端口连接服务端。不能与同机 WireGuard 监听端口相同。"
              : "客户端使用此 TCP 端口连接服务端。"}
        >
          <input name="udp2raw_server_listen_port" defaultValue={defaults?.server_listen_port || ""} inputMode="numeric" required={enabled} disabled={disabled} />
        </Field>
        <Field label="服务端转发到 IP" hint="解包后的 WireGuard UDP 报文要发送到的本机地址；WireGuard 运行在同一台机器时使用 127.0.0.1。">
          <input name="udp2raw_server_forward_host" defaultValue={defaults?.server_forward_host || "127.0.0.1"} required={enabled} disabled={disabled} />
        </Field>
        <Field label="服务端转发到端口" hint="填写服务端侧 WireGuard 实际监听的 UDP 端口；留空会自动使用服务端 WireGuard 监听端口。">
          <input
            key={`udp2raw-forward-port-${serverSide}-${forwardPortDefault}`}
            name="udp2raw_server_forward_port"
            defaultValue={forwardPortDefault}
            placeholder="自动使用服务端 WireGuard 监听端口"
            inputMode="numeric"
            disabled={disabled}
          />
        </Field>
        <Field label="客户端本地监听地址" hint="本机 WireGuard 会把加密报文发送到这里；通常保持 127.0.0.1，避免暴露到外网。">
          <input name="udp2raw_client_listen_host" defaultValue={defaults?.client_listen_host || "127.0.0.1"} required={enabled} disabled={disabled} />
        </Field>
        <Field label="客户端本地监听端口" hint="本机 WireGuard 会把报文发送到这个 UDP 端口，再由 udp2raw 转发；不能与同机 WireGuard 监听端口相同。">
          <input name="udp2raw_client_listen_port" defaultValue={defaults?.client_listen_port || ""} inputMode="numeric" required={enabled} disabled={disabled} />
        </Field>
        <Field label="传输模式" hint="FakeTCP 兼容性较常见；UDP 开销较低；ICMP 会根据服务端 IP 自动选择 ICMPv4 或 ICMPv6。">
          <select
            name="udp2raw_raw_mode"
            value={rawMode}
            disabled={disabled}
            onChange={(event) => setRawMode(event.currentTarget.value)}
          >
            <option value="faketcp">FakeTCP</option>
            <option value="udp">UDP</option>
            <option value="icmp">ICMP（自动 IPv4/IPv6）</option>
          </select>
        </Field>
        <Field label="加密模式" hint="这里保护的是中间层报文外观，业务数据仍由 WireGuard 加密；优先使用 xor，追求最低开销可选 none。">
          <select name="udp2raw_cipher_mode" defaultValue={defaults?.cipher_mode || "xor"} disabled={disabled}>
            <option value="xor">xor</option>
            <option value="aes128cbc">aes128cbc</option>
            <option value="none">none</option>
          </select>
        </Field>
        <Field label="认证模式" hint="用于识别合法的 udp2raw 对端；md5 兼容性较好，simple 或 none 开销更低。">
          <select name="udp2raw_auth_mode" defaultValue={defaults?.auth_mode || "md5"} disabled={disabled}>
            <option value="md5">MD5（兼容默认）</option>
            <option value="simple">Simple（低开销）</option>
            <option value="none">None（最低开销）</option>
            <option value="crc32">CRC32</option>
            <option value="hmac_sha1">HMAC-SHA1</option>
          </select>
        </Field>
        <Field label="共享密码" hint={defaults?.has_password ? "已保存共享密码。留空保留原值，填写新值后双方同时更新。" : "留空时主控会自动生成双方使用的共享密码。"}>
          <input type="password" autoComplete="new-password" name="udp2raw_password" disabled={disabled} />
        </Field>
        <label className="checkField wideField">
          <input name="udp2raw_auto_rule" type="checkbox" defaultChecked={defaults?.auto_rule ?? true} disabled={disabled} />
          <span>启用 udp2raw 自动规则（-a）</span>
        </label>
        {rawMode === "icmp" && (
          <div className="formNotice wideField">
            IPv4 使用 ICMP Echo，IPv6 使用 ICMPv6 Echo。请确认双方系统和中间网络允许对应报文。监听地址保留 0.0.0.0 或 :: 时，主控将服务端绑定到连接 IP，避免自动规则影响其他 ICMP 流量。
          </div>
        )}
        <div className="formNotice wideField">
          {serverSide === "peer"
            ? "本端 WireGuard 将报文发给本机 udp2raw 客户端，对端解包后转发给对端 WireGuard。"
            : "对端 WireGuard 将报文发给对端 udp2raw 客户端，本端解包后转发给本机 WireGuard。"}
          {rawMode === "icmp"
            ? "OpenWrt 作为服务端时，请确认入口防火墙区域允许对应的 Echo 请求。"
            : `OpenWrt 作为服务端时，需在入口防火墙区域放行服务端的 ${rawMode === "udp" ? "UDP" : "TCP"} 监听端口。`}
        </div>
        <div className="formNotice wideField">
          数据流：WireGuard → 本地 udp2raw 客户端 → 中间网络 → udp2raw 服务端 → 服务端 WireGuard。
        </div>
      </fieldset>
    </FormSection>
  );
}
