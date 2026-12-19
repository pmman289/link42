import { formText, splitList, submittedEndpoints, uniqueList } from "./formValues";
import type { NodeItem } from "./types";

type NodeAddresses = Pick<NodeItem, "endpoint_ips" | "hostname" | "public_ip" | "management_ip">;

/** 入口列表来自用户配置。旧节点尚无入口列表时才用上报字段补齐。 */
export function nodeEndpointOptions(node: NodeAddresses): string[] {
  const saved = uniqueList(node.endpoint_ips || []);
  return saved.length ? saved : uniqueList([node.public_ip || "", node.management_ip || "", node.hostname || ""]);
}

/** 不把 Agent 上报的主机名和独立管理地址当作表单修改回写。 */
export function nodeFormPayload(form: FormData, entries: string[], existing?: NodeAddresses) {
  const endpoints = submittedEndpoints(entries, formText(form, "endpoint_ip_draft"));
  const primary = endpoints[0] || null;
  const legacy = primary && primary.length <= 64 ? primary : null;
  const previous = existing?.endpoint_ips?.[0];
  return {
    name: formText(form, "name"),
    region: formText(form, "region") || null,
    endpoint_ips: endpoints,
    internal_ipv4s: splitList(formText(form, "internal_ipv4s")),
    topology_endpoint: formText(form, "topology_endpoint") || primary,
    ...(!existing || existing.management_ip === previous ? { management_ip: legacy } : {}),
    ...(!existing || existing.public_ip === previous ? { public_ip: legacy } : {}),
    ...(existing ? { github_proxy_url: formText(form, "github_proxy_url") || null } : {}),
  };
}
