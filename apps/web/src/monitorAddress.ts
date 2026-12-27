import ipaddr from "ipaddr.js";
import { ipVersion, isIpAddress } from "./formRules";
import type { ConnectionEndpointItem, ConnectionItem } from "./types";

/** 兼容历史裸 IP。先用与表单相同的规则校验，忽略对端机器上的接口作用域。 */
function addresses(values: unknown[]) {
  return values.flatMap((value) => {
    if (typeof value !== "string") return [];
    const [host, mask, ...rest] = value.trim().split("/");
    const version = ipVersion(host);
    if (!version || rest.length) return [];
    const bits = version === 6 ? 128 : 32;
    const prefix = mask === undefined ? bits : Number(mask);
    if (mask !== undefined && (!/^\d+$/.test(mask) || prefix > bits)) return [];
    const ip = host.trim().split("%")[0];
    try {
      return [{ address: ipaddr.parse(ip), prefix, isHost: prefix === bits }];
    } catch {
      // 单条历史地址无法解析时仍继续检查其余地址。
      return [];
    }
  });
}

function localDevice(local: ConnectionEndpointItem, serviceManager: string) {
  const name = local.interface_name;
  // OpenWrt 的 GRE 逻辑接口名和内核设备名不同。前缀取决于外层协议。
  if (!name || serviceManager !== "openwrt-uci" || !local.endpoint_ref.startsWith("gre:")) return name;
  const outer = local.protocol_config.outer_local_ip;
  const version = typeof outer === "string" && ipVersion(outer);
  return version ? `gre${version}-${name}` : "";
}

/** 对端接口优先于手动备注。只有缺少对端地址的单端连接才允许从主机路由推断。 */
export function suggestedIp(connection: ConnectionItem, key: string, serviceManager = ""): string {
  const local = connection.endpoints.find((ep) => ep.endpoint_ref === key);
  if (!local) return "";
  const peer = connection.endpoints.find((ep) => ep !== local);
  const manual = local.protocol_config.peer_tunnel_ips;
  const known = peer?.tunnel_ips ?? (Array.isArray(manual) ? manual : []);
  const routes = addresses(local.routes);
  const candidates = peer || known.length ? addresses(known) : routes.filter((route) => route.isHost);
  const own = new Set(addresses(local.tunnel_ips).map(({ address }) => address.toString()));
  // 自定义 AllowedIPs 可能只放行了部分隧道地址。GRE 的 routes 不是访问控制列表。
  const checkAllowed = connection.protocol_type === "wireguard" && known.length > 0 && local.routes.length > 0;
  const device = localDevice(local, serviceManager);
  let ipv4Local = "";
  let fallback = "";
  for (const { address } of candidates) {
    const host = address.toString();
    const range = address.range();
    if (own.has(host) || ["unspecified", "broadcast", "loopback", "multicast", "ipv4Mapped"].includes(range)) continue;
    if (checkAllowed && !routes.some((route) =>
      route.address.kind() === address.kind() && address.match(route.address, route.prefix))) continue;
    if (range !== "linkLocal") {
      fallback ||= host;
    } else if (address.kind() === "ipv4") {
      ipv4Local ||= host;
    } else {
      const scoped = `${host}%${device}`;
      if (device && isIpAddress(scoped)) return scoped;
    }
  }
  return ipv4Local || fallback;
}
