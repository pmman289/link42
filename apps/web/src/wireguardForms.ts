import type { MiddlewareConfig } from "./types";
import { formText, optionalInt, splitList } from "./formValues";

export type MiddlewareDraft = {
  type: MiddlewareConfig["type"] | "none";
  enabled: boolean;
  serverSide: "local" | "peer";
};

export function middlewareDraft(current?: MiddlewareConfig | null): MiddlewareDraft {
  return {
    type: current?.type ?? "none",
    enabled: current?.enabled ?? false,
    serverSide: current?.type === "udp2raw" ? current.server_side : "peer",
  };
}

/** 下拉框选中的类型可处于停用状态。停用时按直连校验和提交。 */
export function activeMiddleware(draft: MiddlewareDraft) {
  return draft.enabled ? draft.type : "none";
}

/** 只为新连接提供建议值，已有配置或用户手动输入的 MTU 优先。 */
export function suggestedManagedMtu(draft: MiddlewareDraft, initial: number) {
  const type = activeMiddleware(draft);
  if (type === "udp2raw") return 1300;
  if (type === "mimic") return 1408;
  return initial;
}

/** 创建时对端和接口使用同一个表单，单独编辑对端时没有字段前缀。 */
export function manualPeerPayload(form: FormData, prefix: "" | "peer_" = "") {
  const text = (name: string) => formText(form, prefix + name);
  return {
    name: text("name") || null,
    public_key: text("public_key"),
    preshared_key: text("preshared_key") || null,
    clear_preshared_key: text("clear_preshared_key") === "on",
    endpoint_host: text("endpoint_host") || null,
    endpoint_port: optionalInt(text("endpoint_port"), "入口端口"),
    allowed_ips: splitList(text("allowed_ips")),
    persistent_keepalive: optionalInt(text("persistent_keepalive"), "保活间隔"),
    peer_custom_config: formText(form, "peer_custom_config") || null,
  };
}

/** 对端随新建请求一起提交。单独编辑接口不能隐式改动已保存的对端。 */
export function manualInterfacePayload(form: FormData, mode: "create" | "update") {
  return {
    name: formText(form, "name"),
    tunnel_ips: splitList(formText(form, "tunnel_ips")),
    ...(form.has("dns") ? { dns: splitList(formText(form, "dns")) } : {}),
    listen_port: optionalInt(form.get("listen_port"), "监听端口"),
    private_key: formText(form, "private_key") || null,
    public_key: formText(form, "public_key") || null,
    mtu: optionalInt(form.get("mtu"), "MTU") ?? 1420,
    table_name: formText(form, "table_name") || null,
    interface_custom_config: formText(form, "interface_custom_config") || null,
    ...(mode === "update" ? { clear_private_key: form.get("clear_private_key") === "on" } : {}),
    ...(mode === "create" && formText(form, "peer_public_key") ? { peer: manualPeerPayload(form, "peer_") } : {}),
  };
}

/** 保存成功后仅清理已提交的密钥，不覆盖请求期间继续填写的字段。 */
export function clearSubmittedKey(form: HTMLFormElement, submitted: FormData, name: "private_key" | "preshared_key" | "udp2raw_password") {
  const input = form.elements.namedItem(name);
  if (input instanceof HTMLInputElement && input.value === submitted.get(name)) input.value = "";
  const clear = form.elements.namedItem("clear_" + name);
  if (clear instanceof HTMLInputElement && submitted.has(clear.name)) clear.checked = false;
}

// 从表单中读取并组装 udp2raw 配置。
function readUdp2RawForm(
  form: FormData,
  localListenPort?: number | null,
  peerListenPort?: number | null,
): Record<string, unknown> | null {
  const enabled = form.get("udp2raw_enabled") === "on" || form.get("udp2raw_enabled_state") === "on";
  if (!enabled) return null;
  const serverSide = String(form.get("udp2raw_server_side") || "peer");
  const serverForwardPort =
    optionalInt(form.get("udp2raw_server_forward_port"), "udp2raw 服务端转发目的端口") ??
    (serverSide === "local" ? localListenPort ?? null : peerListenPort ?? null);
  return {
    enabled: true,
    server_side: serverSide,
    server_listen_host: String(form.get("udp2raw_server_listen_host") || "0.0.0.0").trim(),
    server_connect_host: String(form.get("udp2raw_server_connect_host") || "").trim() || null,
    server_listen_port: optionalInt(form.get("udp2raw_server_listen_port"), "udp2raw 服务端监听端口"),
    server_forward_host: String(form.get("udp2raw_server_forward_host") || "127.0.0.1").trim(),
    server_forward_port: serverForwardPort,
    client_listen_host: String(form.get("udp2raw_client_listen_host") || "127.0.0.1").trim(),
    client_listen_port: optionalInt(form.get("udp2raw_client_listen_port"), "udp2raw 客户端本地监听端口"),
    raw_mode: String(form.get("udp2raw_raw_mode") || "faketcp"),
    cipher_mode: String(form.get("udp2raw_cipher_mode") || "xor"),
    auth_mode: String(form.get("udp2raw_auth_mode") || "md5"),
    password: String(form.get("udp2raw_password") || "").trim() || null,
    auto_rule: form.get("udp2raw_auto_rule") === "on",
  };
}

// 从表单中读取并组装 mimic 配置。
function readMimicForm(form: FormData): Record<string, unknown> | null {
  const enabled = form.get("mimic_enabled") === "on" || form.get("mimic_enabled_state") === "on";
  if (!enabled) return null;
  return {
    enabled: true,
    local_bind_interface: String(form.get("mimic_local_bind_interface") || "").trim(),
    peer_bind_interface: String(form.get("mimic_peer_bind_interface") || "").trim(),
    xdp_mode: String(form.get("mimic_xdp_mode") || "skb"),
    link_type: String(form.get("mimic_link_type") || "eth").trim() || "eth",
    handshake_interval: optionalInt(form.get("mimic_handshake_interval"), "mimic 握手间隔"),
    keepalive_interval: optionalInt(form.get("mimic_keepalive_interval"), "mimic 保活间隔"),
    padding: optionalInt(form.get("mimic_padding"), "mimic 填充长度"),
  };
}

/** 两端入口保留用户设置的真实地址，代理回环地址只由控制器写入节点配置。 */
export function managedInterfacePayload(form: FormData, middleware: "udp2raw" | "mimic" | "none") {
  const localPort = optionalInt(form.get("local_listen_port"), "本端监听端口");
  const peerPort = optionalInt(form.get("peer_listen_port"), "对端监听端口");
  const localAllowed = splitList(formText(form, "local_allowed_ips"));
  const peerAllowed = splitList(formText(form, "peer_allowed_ips"));
  return {
    local_interface_name: formText(form, "local_interface_name"),
    peer_interface_name: formText(form, "peer_interface_name") || formText(form, "local_interface_name"),
    local_tunnel_ips: splitList(formText(form, "local_tunnel_ips")),
    peer_tunnel_ips: splitList(formText(form, "peer_tunnel_ips")),
    local_allowed_ips: localAllowed.length ? localAllowed : null,
    peer_allowed_ips: peerAllowed.length ? peerAllowed : null,
    local_endpoint_host: formText(form, "local_endpoint_host") || null,
    local_endpoint_port: optionalInt(form.get("local_endpoint_port"), "本端入口端口"),
    peer_endpoint_host: formText(form, "peer_endpoint_host") || null,
    peer_endpoint_port: optionalInt(form.get("peer_endpoint_port"), "对端入口端口"),
    local_listen_port: localPort,
    peer_listen_port: peerPort,
    mtu: optionalInt(form.get("mtu"), "MTU") ?? 1420,
    table_name: formText(form, "table_name") || null,
    ...(form.has("persistent_keepalive") ? { persistent_keepalive: optionalInt(form.get("persistent_keepalive"), "保活间隔") } : {}),
    local_interface_custom_config: formText(form, "local_interface_custom_config") || null,
    local_peer_custom_config: formText(form, "local_peer_custom_config") || null,
    peer_interface_custom_config: formText(form, "peer_interface_custom_config") || null,
    peer_peer_custom_config: formText(form, "peer_peer_custom_config") || null,
    udp2raw: middleware === "udp2raw" ? readUdp2RawForm(form, localPort, peerPort) : null,
    mimic: middleware === "mimic" ? readMimicForm(form) : null,
  };
}
