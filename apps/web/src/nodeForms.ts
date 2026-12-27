import { formText, splitList, submittedEndpoints, uniqueList } from "./formValues";
import { regionInputValue } from "./regions";
import type { NodeCreateResult, NodeItem } from "./types";

type NodeAddresses = Pick<NodeItem, "endpoint_ips" | "hostname" | "public_ip" | "management_ip">;

/** 旧主控没有此字段。新主控明确返回 null 时不能回退到浏览器缓存的地址。 */
export function issuedControllerUrl(result: NodeCreateResult, fallback: string): string {
  return result.effective_controller_url === undefined
    ? result.node.agent_controller_url ?? fallback
    : result.effective_controller_url ?? "";
}

/** 入口列表来自用户配置。旧节点尚无入口列表时才用上报字段补齐。 */
export function nodeEndpointOptions(node: NodeAddresses): string[] {
  const saved = uniqueList(node.endpoint_ips || []);
  return saved.length ? saved : uniqueList([node.public_ip || "", node.management_ip || "", node.hostname || ""]);
}

/** 不把 Agent 上报的主机名和独立管理地址当作表单修改回写。 */
export function nodeFormPayload(
  form: FormData, entries: string[], existing?: NodeAddresses & Partial<Pick<NodeItem, "region">>,
) {
  const endpoints = submittedEndpoints(entries, formText(form, "endpoint_ip_draft"));
  const primary = endpoints[0] || null;
  const legacy = primary && primary.length <= 64 ? primary : null;
  const previous = existing?.endpoint_ips?.[0];
  const controller = existing ? "agent_controller_url" : "controller_url";
  const region = formText(form, "region") || null;
  return {
    name: formText(form, "name"),
    // 旧库里的空格和空字符串也可能用于精确查询，未改动时不重写它们。
    ...(form.has("region") && region !== regionInputValue(existing?.region) ? { region } : {}),
    endpoint_ips: endpoints,
    internal_ipv4s: splitList(formText(form, "internal_ipv4s")),
    topology_endpoint: formText(form, "topology_endpoint") || primary,
    ...(form.has(controller) ? { agent_controller_url: formText(form, controller) || null } : {}),
    ...(!existing || existing.management_ip === previous ? { management_ip: legacy } : {}),
    ...(!existing || existing.public_ip === previous ? { public_ip: legacy } : {}),
    ...(existing ? { github_proxy_url: formText(form, "github_proxy_url") || null } : {}),
  };
}
