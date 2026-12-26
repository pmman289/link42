import { normalizeControllerUrl } from "./agentInstall";
import { splitList, submittedEndpoints } from "./formValues";
import type { FormFieldRule, FormRule, FormValidationIssue, FormValues } from "./formValidation";

type FieldValidator = NonNullable<FormFieldRule["validate"]>;

export type NodeFormContext = {
  endpointIps: string[];
};

export type ManagedWireGuardFormContext = {
  middlewareType: "none" | "udp2raw" | "mimic";
  requirePeerNode: boolean;
};

/** 读取字段的首个字符串值。 */
export function stringValue(value: FormDataEntryValue | FormDataEntryValue[] | undefined): string {
  const first = Array.isArray(value) ? value[0] : value;
  return typeof first === "string" ? first.trim() : "";
}

/** 读取指定字段的去空字符串。 */
export function fieldString(values: FormValues, name: string): string {
  return stringValue(values[name]);
}

/** 判断指定复选框是否处于选中状态。 */
export function fieldChecked(values: FormValues, name: string): boolean {
  return fieldString(values, name) === "on";
}

/** 校验整数文本并返回用户可理解的错误。 */
function integerRule(label: string, minimum?: number, maximum?: number): FieldValidator {
  return (value) => {
    const text = stringValue(value);
    if (!/^-?\d+$/.test(text)) return `${label}必须是整数`;
    const parsed = Number(text);
    if (!Number.isSafeInteger(parsed)) return `${label}超出可支持范围`;
    if (minimum !== undefined && parsed < minimum) return `${label}不能小于 ${minimum}`;
    if (maximum !== undefined && parsed > maximum) return `${label}不能大于 ${maximum}`;
    return null;
  };
}

/** 校验端口字段。 */
function portRule(label: string): FieldValidator {
  return integerRule(label, 1, 65535);
}

/** 校验 MTU 字段。 */
function mtuRule(value: FormDataEntryValue | FormDataEntryValue[] | undefined): string | null {
  const text = stringValue(value);
  if (!/^\d+$/.test(text)) return "MTU 必须是整数";
  const parsed = Number(text);
  return Number.isSafeInteger(parsed) && parsed >= 576 && parsed <= 9000
    ? null
    : "MTU 必须在 576-9000 之间";
}

/** 校验 HTTP 或 HTTPS URL。 */
function httpUrlRule(label: string): FieldValidator {
  return (value) => {
    try {
      const text = stringValue(value);
      if (!normalizeControllerUrl(text)) return `${label}只能填写不带路径、查询参数或凭据的 HTTP/HTTPS 地址`;
      const parsed = new URL(text);
      if (!["http:", "https:"].includes(parsed.protocol)) return `${label}必须以 http:// 或 https:// 开头`;
      if (!parsed.hostname || parsed.username || parsed.password || parsed.pathname !== "/" || parsed.search || parsed.hash) {
        return `${label}只能填写不带路径、查询参数或凭据的 HTTP/HTTPS 地址`;
      }
      return null;
    } catch {
      return `${label}格式不正确`;
    }
  };
}

/** 校验 IPv4 字面量。 */
function isIpv4Address(value: string): boolean {
  const octets = value.split(".");
  return octets.length === 4 && octets.every((item) => /^(?:0|[1-9]\d{0,2})$/.test(item) && Number(item) <= 255);
}

/** URL 的 IPv6 序列化统一压缩、大小写和内嵌 IPv4，接口作用域单独保留。 */
function ipv6Identity(value: string): string | null {
  if (!value.includes(":") || !/^[\da-f:.]+(?:%[a-z0-9_.-]{1,15})?$/i.test(value)) return null;
  const [address, zone] = value.split("%");
  if (zone?.startsWith("-") || zone === "." || zone === "..") return null;
  try {
    const host = new URL(`http://[${address}]/`).hostname;
    return zone ? `${host}%${zone}` : host;
  } catch {
    return null;
  }
}

/** 与主控的 _endpoint_identity 一致。仅比较字面量，不解析 DNS。 */
export function endpointIdentity(value: string | null | undefined): string {
  const text = value?.trim() ?? "";
  const host = text.startsWith("[") && text.endsWith("]") && text.includes(":") ? text.slice(1, -1) : text;
  if (isIpv4Address(host)) return "ipv4:" + host;
  const ipv6 = ipv6Identity(host);
  if (ipv6) return "ipv6:" + ipv6;
  const name = host.replace(/\.$/, "").toLowerCase();
  return name ? "dns:" + name : "";
}

/** 判断文本是否为 IP 字面量。 */
export function isIpAddress(value: string): boolean {
  return ipVersion(value) !== 0;
}

/** 返回 IP 地址版本，非法地址返回 0。 */
export function ipVersion(value: string): 0 | 4 | 6 {
  if (isIpv4Address(value.trim())) return 4;
  if (ipv6Identity(value.trim())) return 6;
  return 0;
}

/** 校验 CIDR 列表文本。 */
export function isCidrList(value: string): boolean {
  const entries = splitList(value);
  return entries.length > 0 && entries.every((item) => {
    const [address, prefix, ...rest] = item.split("/");
    if (!address || !prefix || rest.length || /[\s%]/.test(address) || !/^\d+$/.test(prefix)) return false;
    const version = ipVersion(address);
    const number = Number(prefix);
    return version === 4 ? number <= 32 : version === 6 ? number <= 128 : false;
  });
}

/** 校验可选 CIDR 列表字段。 */
function cidrListRule(label: string): FieldValidator {
  return (value) => isCidrList(stringValue(value)) ? null : `${label}必须使用 CIDR 格式，多个地址请用逗号分隔`;
}

/** 判断 CIDR 列表中是否包含 IPv6 地址。 */
function containsIpv6Cidr(value: string): boolean {
  return value.split(/[,\n]+/).some((item) => item.split("/")[0]?.trim().includes(":"));
}

/** 校验包含 IPv6 隧道地址时的最小 MTU。 */
function validateTunnelMtu(values: FormValues, tunnelFields: string[]): FormValidationIssue[] {
  const mtuText = fieldString(values, "mtu") || "1420";
  const hasIpv6 = tunnelFields.some((name) => containsIpv6Cidr(fieldString(values, name)));
  return hasIpv6 && Number(mtuText) < 1280
    ? [{ field: "mtu", message: "使用 IPv6 接口地址时，MTU 不能小于 1280" }]
    : [];
}

/** 校验 WireGuard 密钥的基础格式。 */
function wireGuardKeyRule(label: string): FieldValidator {
  return (value) => /^[A-Za-z0-9+/]{43}=$/.test(stringValue(value)) ? null : `${label}应为 44 位 base64 字符串`;
}

/** 校验 Linux WireGuard 接口名。 */
function linuxInterfaceRule(label: string): FieldValidator {
  return (value) => /^(?!-|\.{1,2}$)[A-Za-z0-9_.-]{1,15}$/.test(stringValue(value))
    ? null
    : `${label}最多 15 个字符，只能包含英文字母、数字、下划线、点和短横线`;
}

/** 校验上传 Logo 的类型和大小。 */
function siteLogoRule(value: FormDataEntryValue | FormDataEntryValue[] | undefined): string | null {
  const first = Array.isArray(value) ? value[0] : value;
  if (!(first instanceof File)) return "请选择有效的 Logo 文件";
  if (first.size > 3 * 1024 * 1024) return "Logo 文件不能超过 3 MiB";
  return ["image/png", "image/jpeg", "image/webp"].includes(first.type)
    ? null
    : "Logo 仅支持 PNG、JPEG 或 WebP 格式";
}

/** 校验 GRE 接口名。 */
function greInterfaceRule(label: string): FieldValidator {
  return (value) => /^(?!-)[A-Za-z0-9_-]{1,15}$/.test(stringValue(value))
    ? null
    : `${label}最多 15 个字符，只能包含字母、数字、下划线和连字符`;
}

/** 校验 GRE Key。 */
function greKeyRule(value: FormDataEntryValue | FormDataEntryValue[] | undefined): string | null {
  const text = stringValue(value);
  if (!/^\d+$/.test(text)) return "GRE Key 必须是整数";
  const parsed = Number(text);
  return Number.isSafeInteger(parsed) && parsed >= 0 && parsed <= 4294967295
    ? null
    : "GRE Key 必须在 0-4294967295 之间";
}

/** 创建字段规则的简写。 */
function field<Context = unknown>(rule: FormFieldRule<Context>): FormFieldRule<Context> {
  return rule;
}

/** 比较已校验的字面量，IPv6 压缩和展开写法应视为同一地址。 */
function sameIp(left: string, right: string): boolean {
  return endpointIdentity(left) === endpointIdentity(right);
}

/** 校验 GRE 外层地址和高级映射地址之间的关系。 */
function validateGreOuterAddresses(values: FormValues, managed: boolean): FormValidationIssue[] {
  const localName = managed ? "local_outer_ip" : "outer_local_ip";
  const peerName = managed ? "peer_outer_ip" : "outer_remote_ip";
  const local = fieldString(values, localName);
  const peer = fieldString(values, peerName);
  const version = ipVersion(local);
  if (!version || ipVersion(peer) !== version) {
    return [{ field: peerName, message: "GRE 双方外层地址必须是同一版本的 IPv4 或 IPv6 地址" }];
  }
  if (sameIp(local, peer)) return [{ field: peerName, message: "GRE 双方外层地址不能相同" }];
  if (managed) {
    for (const name of ["local_bind_ip", "local_remote_ip", "peer_bind_ip", "peer_remote_ip"]) {
      const value = fieldString(values, name);
      if (value && ipVersion(value) !== version) {
        return [{ field: name, message: "GRE 高级外层映射地址必须与主外层地址使用相同 IP 版本" }];
      }
    }
    for (const side of ["local", "peer"]) {
      const bind = fieldString(values, side + "_bind_ip") || (side === "local" ? local : peer);
      const remote = fieldString(values, side + "_remote_ip") || (side === "local" ? peer : local);
      if (sameIp(bind, remote)) {
        const field = fieldString(values, side + "_remote_ip") ? side + "_remote_ip" : side + "_bind_ip";
        return [{ field, message: "同一端的 GRE 绑定 IP 和连接对端 IP 不能相同" }];
      }
    }
  }
  if (version === 4 && fieldString(values, "ttl") && !fieldChecked(values, "pmtudisc")) {
    return [{ field: "pmtudisc", message: "填写 GRE TTL 时必须启用路径 MTU 探测" }];
  }
  if (version === 4 && fieldChecked(values, "encaplimit_enabled")) {
    return [{ field: "encaplimit_enabled", message: "IPv6 封装限制仅适用于 GRE over IPv6" }];
  }
  return [];
}

/** 校验 udp2raw 和同机 WireGuard 监听端口不会冲突。 */
function validateUdp2Raw(values: FormValues): FormValidationIssue[] {
  const enabled = fieldChecked(values, "udp2raw_enabled") || fieldString(values, "udp2raw_enabled_state") === "on";
  if (!enabled) return [];
  const serverSide = fieldString(values, "udp2raw_server_side") || "peer";
  const rawMode = fieldString(values, "udp2raw_raw_mode") || "faketcp";
  const localWireGuardPort = fieldString(values, "local_listen_port");
  const peerWireGuardPort = fieldString(values, "peer_listen_port");
  const serverWireGuardField = serverSide === "local" ? "local_listen_port" : "peer_listen_port";
  const clientWireGuardField = serverSide === "local" ? "peer_listen_port" : "local_listen_port";
  const serverWireGuardPort = serverSide === "local" ? localWireGuardPort : peerWireGuardPort;
  const clientWireGuardPort = serverSide === "local" ? peerWireGuardPort : localWireGuardPort;
  const serverSessionPort = fieldString(values, "udp2raw_server_listen_port");
  const clientListenPort = fieldString(values, "udp2raw_client_listen_port");
  const issues: FormValidationIssue[] = [];
  if (clientWireGuardPort && Number(clientWireGuardPort) === Number(clientListenPort)) {
    issues.push({ field: clientWireGuardField, message: "udp2raw 客户端本地监听端口不能与同机 WireGuard 监听端口相同" });
  }
  if (rawMode === "udp" && serverWireGuardPort && Number(serverWireGuardPort) === Number(serverSessionPort)) {
    issues.push({ field: serverWireGuardField, message: "UDP 模式下，udp2raw 服务端会话端口不能与同机 WireGuard 监听端口相同" });
  }
  return issues;
}

export const loginFormRule: FormRule = {
  fields: [field({ name: "username", label: "用户名", required: true }), field({ name: "password", label: "密码", required: true })],
};

export const settingsFormRule: FormRule = {
  fields: [
    field({ name: "controller_url", label: "主控访问地址", required: true, validate: httpUrlRule("主控访问地址") }),
    field({ name: "username", label: "用户名", required: true }),
    field({ name: "site_title", label: "站点标题", required: true }),
    field({ name: "site_logo_file", label: "Logo", validate: siteLogoRule }),
    field({ name: "new_password", label: "新密码", validate: (value) => stringValue(value).length >= 6 ? null : "新密码至少需要 6 个字符" }),
  ],
  validate: (values) => values.new_password && !fieldString(values, "new_password")
    ? [{ field: "new_password", message: "新密码不能只包含空白字符" }] : [],
};

export const lookingGlassTokenFormRule: FormRule = {
  fields: [
    field({ name: "lg_name", label: "令牌名称", required: true,
      validate: (value) => stringValue(value).length <= 120 ? null : "令牌名称不能超过 120 字" }),
    field({ name: "lg_scopes", label: "令牌权限", required: true }),
  ],
};

export const portInventoryEntryFormRule: FormRule = {
  fields: [
    field({ name: "protocol", label: "协议", required: true, validate: (value) => ["TCP", "UDP"].includes(stringValue(value)) ? null : "协议只能选择 TCP 或 UDP" }),
    field({ name: "port", label: "端口号", required: true, validate: portRule("端口号") }),
  ],
};

export const linkMonitorFormRule: FormRule = {
  fields: [
    field({ name: "name", label: "监测名称", validate: (value) => stringValue(value).length <= 80 ? null : "监测名称不能超过 80 字" }),
    field({ name: "target_host", label: "目标 IP", required: true, validate: (value) => isIpAddress(stringValue(value)) ? null : "目标必须填写 IPv4 或 IPv6 地址" }),
    field({ name: "interval_seconds", label: "检测间隔", required: true, validate: integerRule("检测间隔", 1, 300) }),
    field({ name: "retention_days", label: "保留时间", required: true, validate: integerRule("保留时间", 1, 90) }),
  ],
};

function validateNodeEndpoints(values: FormValues, context: NodeFormContext): FormValidationIssue[] {
  const entries = submittedEndpoints(context.endpointIps, fieldString(values, "endpoint_ip_draft"));
  if (!entries.length) return [{ field: "endpoint_ip_draft", message: "请至少填写一个节点入口地址" }];
  if (entries.length > 32) return [{ field: "endpoint_ip_draft", message: "入口地址最多填写 32 个" }];
  if (entries.some((item) => !validEndpointHost(item))) {
    return [{ field: "endpoint_ip_draft", message: "请检查入口地址，填写 IP 或域名，单个地址最长 255 个字符" }];
  }
  return [];
}

const internalAddresses: FieldValidator = (value) => {
  const addresses = splitList(stringValue(value)).map((item) => item.replace(/\/32$/, ""));
  if (!addresses.length || addresses.some((item) => !isIpv4Address(item))) return "固定内网地址只支持 IPv4 地址或 /32 前缀";
  if (new Set(addresses).size !== addresses.length) return "固定内网地址不能重复";
  if (addresses.length > 128) return "固定内网地址最多填写 128 个";
  return null;
};

const proxyUrl: FieldValidator = (value) => {
  const text = stringValue(value);
  const message = "请填写有效的 HTTP 或 HTTPS 代理地址，不可包含凭据、查询参数或片段";
  if (text.length > 500 || !/^https?:\/\/[^/]/i.test(text) || /[\s\x00-\x1f\x7f"'\\#?]/.test(text)) return message;
  try {
    const url = new URL(text);
    return !url.hostname || text.split("/")[2].includes("@") || url.port === "0" ? message : null;
  } catch {
    return message;
  }
};

const nodeFields: FormFieldRule<NodeFormContext>[] = [
  field({ name: "name", label: "节点名称", required: true,
    validate: (value) => stringValue(value).length <= 80 ? null : "节点名称不能超过 80 字" }),
  field({ name: "region", label: "区域", validate: (value) => stringValue(value).length <= 80 ? null : "区域不能超过 80 字" }),
  field({ name: "internal_ipv4s", label: "固定内网地址", validate: internalAddresses }),
  field({ name: "topology_endpoint", label: "拓扑展示地址",
    validate: (value) => stringValue(value).length <= 255 ? null : "拓扑展示地址最多 255 个字符" }),
];

export const nodeCreateFormRule: FormRule<NodeFormContext> = {
  fields: [
    ...nodeFields,
    field({ name: "controller_url", label: "主控地址", required: true, validate: httpUrlRule("主控地址") }),
  ],
  validate: validateNodeEndpoints,
};

export const nodeEditFormRule: FormRule<NodeFormContext> = {
  fields: [...nodeFields, field({ name: "github_proxy_url", label: "GitHub 代理地址", validate: proxyUrl })],
  validate: validateNodeEndpoints,
};

function validatePeerEndpoint(values: FormValues, prefix = ""): FormValidationIssue[] {
  const host = fieldString(values, prefix + "endpoint_host");
  const port = fieldString(values, prefix + "endpoint_port");
  if (host && !port) return [{ field: prefix + "endpoint_port", message: "填写对端入口地址时必须同时填写入口端口" }];
  if (!host && port) return [{ field: prefix + "endpoint_host", message: "填写对端入口端口时必须同时填写入口地址" }];
  if (host && !validEndpointHost(host)) return [{ field: prefix + "endpoint_host", message: "对端入口地址应填写 IP 或域名，不含协议和端口" }];
  return [];
}

function validEndpointHost(host: string) {
  if (host.length > 255) return false;
  if (host.startsWith("[") && host.endsWith("]")) return !!ipv6Identity(host.slice(1, -1));
  if (isIpAddress(host)) return true;
  const labels = host.replace(/\.$/, "").split(".");
  if (labels.length === 4 && labels.every((item) => /^\d+$/.test(item))) return false;
  return labels.every((label) => /^[A-Za-z0-9_-]{1,63}$/.test(label) && !label.startsWith("-") && !label.endsWith("-"));
}

const wireGuardDns: FieldValidator = (value) => {
  const entries = splitList(stringValue(value));
  if (entries.length > 64) return "DNS 最多填写 64 项";
  if (!entries.length || entries.some((item) => /[\x00-\x1f\x7f\u0085\u2028\u2029]/.test(item))) {
    return "请用逗号分隔 DNS 地址或搜索域";
  }
  return null;
};

function wireGuardOptionsRule(value: FormDataEntryValue | FormDataEntryValue[] | undefined): string | null {
  const text = stringValue(value);
  if (text.length > 65536) return "高级配置最多 65536 个字符";
  if (text.includes("\0") || /^\s*(?:\[|(?:privatekey|publickey|presharedkey)\s*(?:=|$))/im.test(text)) {
    return "高级配置只接受当前段的选项和注释，请通过专用字段填写密钥";
  }
  return null;
}

export const wireGuardConfigFormRule: FormRule = {
  fields: [
    field({ name: "name", label: "接口名称", required: true, validate: linuxInterfaceRule("接口名称") }),
    field({ name: "tunnel_ips", label: "本端隧道地址", validate: cidrListRule("本端隧道地址") }),
    field({ name: "dns", label: "DNS", validate: wireGuardDns }),
    field({ name: "listen_port", label: "监听端口", validate: portRule("监听端口") }),
    field({ name: "mtu", label: "MTU", validate: mtuRule }),
    field({ name: "public_key", label: "本端公钥", validate: wireGuardKeyRule("本端公钥") }),
    field({ name: "private_key", label: "本端私钥", validate: wireGuardKeyRule("本端私钥") }),
    field({ name: "interface_custom_config", label: "接口高级配置", validate: wireGuardOptionsRule }),
    field({ name: "peer_custom_config", label: "对端高级配置", validate: wireGuardOptionsRule }),
    field({ name: "peer_public_key", label: "对端公钥", validate: wireGuardKeyRule("对端公钥") }),
    field({ name: "peer_preshared_key", label: "预共享密钥", validate: wireGuardKeyRule("预共享密钥") }),
    field({ name: "peer_allowed_ips", label: "经对端路由", validate: cidrListRule("经对端路由") }),
    field({ name: "peer_endpoint_port", label: "对端入口端口", validate: portRule("对端入口端口") }),
    field({ name: "peer_persistent_keepalive", label: "对端保活间隔", validate: integerRule("对端保活间隔", 0, 65535) }),
  ],
  validate: (values) => {
    const issues = validateTunnelMtu(values, ["tunnel_ips"]);
    issues.push(...validatePeerEndpoint(values, "peer_"));
    if (fieldString(values, "private_key") && fieldChecked(values, "clear_private_key")) {
      issues.push({ field: "clear_private_key", message: "不能同时替换并清除本端私钥" });
    }
    const peerFields = [
      "peer_name",
      "peer_preshared_key",
      "peer_allowed_ips",
      "peer_endpoint_host",
      "peer_endpoint_port",
      "peer_persistent_keepalive",
      "peer_custom_config",
    ];
    if (peerFields.some((name) => fieldString(values, name)) && !fieldString(values, "peer_public_key")) {
      issues.push({ field: "peer_public_key", message: "填写对端信息时必须填写对端公钥" });
    }
    return issues;
  },
};

export const wireGuardPeerFormRule: FormRule = {
  fields: [
    field({ name: "peer_custom_config", label: "对端高级配置", validate: wireGuardOptionsRule }),
    field({ name: "public_key", label: "对端公钥", required: true, validate: wireGuardKeyRule("对端公钥") }),
    field({ name: "preshared_key", label: "预共享密钥", validate: wireGuardKeyRule("预共享密钥") }),
    field({ name: "allowed_ips", label: "经对端路由", validate: cidrListRule("经对端路由") }),
    field({ name: "endpoint_port", label: "对端入口端口", validate: portRule("对端入口端口") }),
    field({ name: "persistent_keepalive", label: "保活间隔", validate: integerRule("保活间隔", 0, 65535) }),
  ],
  validate: (values) => {
    const issues = validatePeerEndpoint(values);
    if (fieldString(values, "preshared_key") && fieldChecked(values, "clear_preshared_key")) {
      issues.push({ field: "clear_preshared_key", message: "不能同时替换并清除预共享密钥" });
    }
    return issues;
  },
};

export const managedWireGuardFormRule: FormRule<ManagedWireGuardFormContext> = {
  fields: [
    ...["local_interface", "local_peer", "peer_interface", "peer_peer"].map((section) =>
      field({ name: section + "_custom_config", label: "高级配置", validate: wireGuardOptionsRule })),
    field<ManagedWireGuardFormContext>({ name: "peer_node_id", label: "对端节点", required: (_values, context) => context.requirePeerNode }),
    field({ name: "local_interface_name", label: "本端接口名称", required: true, validate: linuxInterfaceRule("本端接口名称") }),
    field({ name: "peer_interface_name", label: "对端接口名称", required: true, validate: linuxInterfaceRule("对端接口名称") }),
    field({ name: "local_tunnel_ips", label: "本端隧道地址", required: true, validate: cidrListRule("本端隧道地址") }),
    field({ name: "peer_tunnel_ips", label: "对端隧道地址", required: true, validate: cidrListRule("对端隧道地址") }),
    field({ name: "local_allowed_ips", label: "本端经对端路由", validate: cidrListRule("本端经对端路由") }),
    field({ name: "peer_allowed_ips", label: "对端经本端路由", validate: cidrListRule("对端经本端路由") }),
    field<ManagedWireGuardFormContext>({
      name: "local_listen_port",
      label: "本端监听端口",
      required: (values, context) => context.middlewareType === "mimic"
        || (context.middlewareType === "udp2raw" && (fieldString(values, "udp2raw_server_side") || "peer") === "local"),
      validate: portRule("本端监听端口"),
    }),
    field<ManagedWireGuardFormContext>({
      name: "peer_listen_port",
      label: "对端监听端口",
      required: (values, context) => context.middlewareType === "mimic"
        || (context.middlewareType === "udp2raw" && (fieldString(values, "udp2raw_server_side") || "peer") === "peer"),
      validate: portRule("对端监听端口"),
    }),
    field<ManagedWireGuardFormContext>({ name: "local_endpoint_host", label: "本端入口地址", required: (_values, context) => context.middlewareType === "mimic" }),
    field<ManagedWireGuardFormContext>({ name: "peer_endpoint_host", label: "对端入口地址", required: (_values, context) => context.middlewareType === "mimic" }),
    field({ name: "local_endpoint_port", label: "本端入口端口", validate: portRule("本端入口端口") }),
    field({ name: "peer_endpoint_port", label: "对端入口端口", validate: portRule("对端入口端口") }),
    field({ name: "mtu", label: "MTU", validate: mtuRule }),
    field({ name: "persistent_keepalive", label: "保活间隔", validate: integerRule("保活间隔", 0, 65535) }),
    field({ name: "udp2raw_server_connect_host", label: "客户端连接服务端 IP", required: (_values, context) => context.middlewareType === "udp2raw", validate: (value) => isIpAddress(stringValue(value)) ? null : "客户端连接服务端地址必须是 IP，不能填写域名" }),
    field({ name: "udp2raw_server_listen_host", label: "服务端监听地址", required: (_values, context) => context.middlewareType === "udp2raw", validate: (value) => isIpAddress(stringValue(value)) ? null : "服务端监听地址必须是 IP" }),
    field<ManagedWireGuardFormContext>({ name: "udp2raw_server_listen_port", label: "服务端会话端口", required: (_values, context) => context.middlewareType === "udp2raw", validate: portRule("服务端会话端口") }),
    field({ name: "udp2raw_server_forward_host", label: "服务端转发到 IP", required: (_values, context) => context.middlewareType === "udp2raw", validate: (value) => isIpAddress(stringValue(value)) ? null : "服务端转发地址必须是 IP" }),
    field({ name: "udp2raw_server_forward_port", label: "服务端转发到端口", validate: portRule("服务端转发到端口") }),
    field({ name: "udp2raw_client_listen_host", label: "客户端本地监听地址", required: (_values, context) => context.middlewareType === "udp2raw", validate: (value) => isIpAddress(stringValue(value)) ? null : "客户端本地监听地址必须是 IP" }),
    field<ManagedWireGuardFormContext>({ name: "udp2raw_client_listen_port", label: "客户端本地监听端口", required: (_values, context) => context.middlewareType === "udp2raw", validate: portRule("客户端本地监听端口") }),
    field({ name: "udp2raw_password", label: "共享密码", validate: (value) => {
      const text = stringValue(value);
      if (/[\x00-\x1f\x7f-\x9f\u2028\u2029]/.test(text)) return "共享密码不能包含换行或控制字符";
      return new TextEncoder().encode(text).byteLength > 999 ? "共享密码不能超过 999 个 UTF-8 字节" : null;
    } }),
    field({ name: "mimic_padding", label: "mimic 填充长度", validate: integerRule("mimic 填充长度", 0, 16) }),
    field({ name: "mimic_handshake_interval", label: "mimic 握手间隔", validate: integerRule("mimic 握手间隔", 0) }),
    field({ name: "mimic_keepalive_interval", label: "mimic 保活时间", validate: integerRule("mimic 保活时间", 0) }),
    field<ManagedWireGuardFormContext>({ name: "mimic_local_bind_interface", label: "mimic 本端出口网卡", required: (_values, context) => context.middlewareType === "mimic" }),
    field<ManagedWireGuardFormContext>({ name: "mimic_peer_bind_interface", label: "mimic 对端出口网卡", required: (_values, context) => context.middlewareType === "mimic" }),
    field({ name: "mimic_xdp_mode", label: "mimic XDP 模式", validate: (value) => ["auto", "native", "skb"].includes(stringValue(value)) ? null : "mimic XDP 模式无效" }),
    field({ name: "mimic_link_type", label: "mimic 链路类型", validate: (value) => ["eth", "none"].includes(stringValue(value)) ? null : "mimic 链路类型必须为 eth 或 none" }),
  ],
  validate: (values, context) => {
    const issues = validateTunnelMtu(values, ["local_tunnel_ips", "peer_tunnel_ips"]);
    for (const side of ["local", "peer"]) {
      const name = side + "_endpoint_host";
      const host = fieldString(values, name);
      if (host && !validEndpointHost(host)) issues.push({ field: name, message: "入口地址应填写 IP 或域名，不含协议和端口" });
      else if (host && context.middlewareType === "mimic" && !isIpAddress(host.replace(/^\[|\]$/g, ""))) {
        issues.push({ field: name, message: "mimic 的两端入口地址都必须是 IP" });
      }
    }
    const udp2rawHost = context.middlewareType === "udp2raw" && fieldString(values, "udp2raw_server_connect_host");
    if (!udp2rawHost && !fieldString(values, "local_endpoint_host") && !fieldString(values, "peer_endpoint_host")) {
      issues.push({ field: "local_endpoint_host", message: "本端或对端至少需要填写一个入口地址" });
    }
    if (context.middlewareType === "udp2raw") issues.push(...validateUdp2Raw(values));
    return issues;
  },
};

const greCommonFields: FormFieldRule[] = [
  field({ name: "local_interface_name", label: "本端接口名称", required: true, validate: greInterfaceRule("本端接口名称") }),
  field({ name: "peer_interface_name", label: "对端接口名称", required: true, validate: greInterfaceRule("对端接口名称") }),
  field({ name: "local_outer_ip", label: "本端外层地址", required: true, validate: (value) => isIpAddress(stringValue(value)) ? null : "本端外层地址必须是 IP" }),
  field({ name: "peer_outer_ip", label: "对端外层地址", required: true, validate: (value) => isIpAddress(stringValue(value)) ? null : "对端外层地址必须是 IP" }),
  field({ name: "local_bind_ip", label: "本端实际绑定 IP", validate: (value) => isIpAddress(stringValue(value)) ? null : "本端实际绑定地址必须是 IP" }),
  field({ name: "local_remote_ip", label: "本端实际连接 IP", validate: (value) => isIpAddress(stringValue(value)) ? null : "本端实际连接地址必须是 IP" }),
  field({ name: "peer_bind_ip", label: "对端实际绑定 IP", validate: (value) => isIpAddress(stringValue(value)) ? null : "对端实际绑定地址必须是 IP" }),
  field({ name: "peer_remote_ip", label: "对端实际连接 IP", validate: (value) => isIpAddress(stringValue(value)) ? null : "对端实际连接地址必须是 IP" }),
  field({ name: "local_tunnel_ips", label: "本端隧道地址", required: true, validate: cidrListRule("本端隧道地址") }),
  field({ name: "peer_tunnel_ips", label: "对端隧道地址", required: true, validate: cidrListRule("对端隧道地址") }),
  field({ name: "local_routes", label: "本端经隧道路由", validate: cidrListRule("本端经隧道路由") }),
  field({ name: "peer_routes", label: "对端经隧道路由", validate: cidrListRule("对端经隧道路由") }),
  field({ name: "mtu", label: "MTU", validate: mtuRule }),
  field({ name: "gre_key", label: "GRE Key", validate: greKeyRule }),
  field({ name: "ttl", label: "TTL", validate: integerRule("TTL", 1, 255) }),
  field({ name: "encaplimit", label: "IPv6 封装限制", validate: integerRule("IPv6 封装限制", 0, 255) }),
];

export const managedGreFormRule: FormRule = {
  fields: [...greCommonFields, field({ name: "risk_accepted", label: "GRE 风险确认", required: true })],
  validate: (values) => [
    ...validateGreOuterAddresses(values, true),
    ...validateTunnelMtu(values, ["local_tunnel_ips", "peer_tunnel_ips"]),
  ],
};

export const managedGreCreateFormRule: FormRule = {
  fields: [
    field({ name: "peer_node_id", label: "对端节点", required: true }),
    ...managedGreFormRule.fields,
  ],
  validate: managedGreFormRule.validate,
};

export const manualGreFormRule: FormRule = {
  fields: [
    field({ name: "interface_name", label: "本端接口名称", required: true, validate: greInterfaceRule("本端接口名称") }),
    field({ name: "peer_interface_name", label: "对端接口名称", validate: greInterfaceRule("对端接口名称") }),
    field({ name: "outer_local_ip", label: "本端外层地址", required: true, validate: (value) => isIpAddress(stringValue(value)) ? null : "本端外层地址必须是 IP" }),
    field({ name: "outer_remote_ip", label: "对端外层地址", required: true, validate: (value) => isIpAddress(stringValue(value)) ? null : "对端外层地址必须是 IP" }),
    field({ name: "tunnel_ips", label: "本端隧道地址", required: true, validate: cidrListRule("本端隧道地址") }),
    field({ name: "peer_tunnel_ips", label: "对端隧道地址", validate: cidrListRule("对端隧道地址") }),
    field({ name: "routes", label: "经隧道路由", validate: cidrListRule("经隧道路由") }),
    field({ name: "mtu", label: "MTU", validate: mtuRule }),
    field({ name: "gre_key", label: "GRE Key", validate: greKeyRule }),
    field({ name: "ttl", label: "TTL", validate: integerRule("TTL", 1, 255) }),
    field({ name: "encaplimit", label: "IPv6 封装限制", validate: integerRule("IPv6 封装限制", 0, 255) }),
    field({ name: "risk_accepted", label: "GRE 风险确认", required: true }),
  ],
  validate: (values) => [
    ...validateGreOuterAddresses(values, false),
    ...validateTunnelMtu(values, ["tunnel_ips"]),
  ],
};
