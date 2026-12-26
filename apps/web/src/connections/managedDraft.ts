import { endpointIdentity } from "../formRules";
import { nodeEndpointOptions } from "../nodeForms";
import type { ConfigItem, ManagedLink, NodeItem, PeerItem } from "../types";

export type ImportSide = { config?: ConfigItem; peer?: PeerItem | null };

type Params = {
  node: NodeItem;
  peerNode?: NodeItem;
  link?: ManagedLink;
  localImport?: ImportSide;
  peerImport?: ImportSide;
  localImportPeerId?: number | null;
};

function end(
  node: NodeItem | undefined, here: ImportSide, opposite: ImportSide, link: ManagedLink | undefined, role: "local" | "peer",
) {
  const { config, peer } = here;
  const addresses = node ? nodeEndpointOptions(node) : [];
  // 入口由对方 Peer 指向本机，公网映射端口不一定等于本机监听端口。
  const importedHost = opposite.peer?.endpoint_host ?? opposite.config?.primary_peer_endpoint_host;
  const mappedPort = opposite.peer?.endpoint_port ?? opposite.config?.primary_peer_endpoint_port;
  const storedHost = link?.[`${role}_endpoint_host`];
  const legacy = link && storedHost === undefined && link.middleware?.type !== "udp2raw";
  const allowed = peer?.allowed_ips ?? config?.primary_peer_allowed_ips ?? [];
  return {
    node, addresses, config, peer,
    imported: !link ? importedHost : undefined,
    host: link ? (legacy ? importedHost : storedHost) ?? "" : importedHost ?? addresses[0] ?? "",
    port: link ? (legacy ? mappedPort : link[`${role}_endpoint_port`]) ?? "" : mappedPort ?? config?.listen_port ?? "",
    allowed: (link || allowed.length ? allowed : opposite.config?.tunnel_ips ?? []).join(", "),
  };
}

/** 导入时读取双方各自的接口与 Peer。仅编辑时使用主控保存的实际入口。 */
export function managedDraft({ node, peerNode, link, localImport, peerImport, localImportPeerId }: Params) {
  let local = link ? { config: link.local_interface, peer: link.local_peer } : localImport ?? {};
  if (!link && local.config && localImportPeerId && peerNode?.id !== localImportPeerId) {
    // 原 Peer 的入口、路由和高级选项属于之前选定的节点。切换后只保留本机接口本身。
    local = { config: {
      ...local.config, primary_peer_endpoint_host: null, primary_peer_endpoint_port: null, primary_peer_allowed_ips: [],
    } };
  }
  const peer = link ? { config: link.peer_interface, peer: link.peer_peer } : peerImport ?? {};
  return {
    local: end(node, local, peer, link, "local"),
    peer: end(peerNode, peer, local, link, "peer"),
    mtu: local.config?.mtu ?? peer.config?.mtu ?? 1420,
    table: local.config ? local.config.table_name : peer.config ? peer.config.table_name : "off",
    keepalive: link ? link.local_peer.persistent_keepalive ?? ""
      : local.peer?.persistent_keepalive ?? peer.peer?.persistent_keepalive ?? 25,
  };
}

export type ManagedDraft = ReturnType<typeof managedDraft>;

export function endpointMismatch(side: ImportSide, target?: NodeItem) {
  if (!target || !side.peer) return false;
  const host = endpointIdentity(side.peer.endpoint_host);
  return !host || ![...(target.endpoint_ips ?? []), target.public_ip, target.management_ip, target.hostname]
    .some((item) => endpointIdentity(item) === host);
}

export function canReplace(item: ConfigItem) {
  return item.source === "imported" && !item.managed && !multiplePeerImport(item);
}

export function multiplePeerImport(item: ConfigItem) {
  return item.source === "imported" && item.warnings?.some((text) => text.includes("多个 Peer"));
}

/** 替换确认只用于本次提交。没有替换对象或地址相符时，绝不授予跳过地址核对的权限。 */
export function replacementOptions(values: FormData, localId: number | null, remoteId: number | null, mismatch: boolean) {
  if (localId && !remoteId) throw new Error("将本端导入配置转为受管连接时，请同时选择对应的对端配置。");
  const replacing = !!(localId || remoteId);
  if (replacing && !values.has("replace_confirmed")) throw new Error("请先确认要清理的配置和监测历史。");
  const force = replacing && mismatch && values.has("force_endpoint_mismatch");
  if (replacing && mismatch && !force) throw new Error("请先核对导入配置的原始入口地址。");
  return {
    replace_local_interface_id: localId,
    replace_peer_interface_id: remoteId,
    force_endpoint_mismatch: force,
  };
}
