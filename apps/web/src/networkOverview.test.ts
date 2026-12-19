import { describe, expect, it } from "vitest";
import { displayNumber, filterLinks, filterNodes, isNodeSelectable, linkQuality, nodeLocation, nodeMap, preferredEnd } from "./networkOverview";
import { monitorTarget, suggestedIp } from "./monitorTarget";
import { nodeServiceManager, nodeSupportsWgQuickImport } from "./nodePlatform";
import { groupTopologyEdges, summarizeMonitors, topologyEdgeSummary } from "./topologyState";
import type { ConnectionEndpointItem, ConnectionItem, LinkMonitorSummary, NodeItem, TopologyEdge } from "./types";

function node(id: number, fields: Partial<NodeItem> = {}): NodeItem {
  return {
    id, name: `机房-${id}`, hostname: "gateway", region: null, status: "online",
    management_ip: null, public_ip: null, endpoint_ips: [], internal_ipv4s: [], topology_endpoint: null,
    github_proxy_url: null, topology_locked: false, topology_x: null, topology_y: null,
    agent_version: null, agent_protocol_version: null, agent_capabilities: [], agent_platform: {},
    agent_update_status: null, agent_last_error: null, middleware_install_status: null, last_seen_at: null, ...fields,
  };
}

const summary: LinkMonitorSummary = {
  monitor_id: 7, target_host: "fd42::2", last_latency_ms: 3, avg_latency_ms: 4, min_latency_ms: 2, max_latency_ms: 5,
  jitter_ms: .4, packet_loss: 0, stability_score: 98, status: "healthy", sample_count: 90, last_checked_at: null,
};
const wg: TopologyEdge = {
  id: "wg-7", connection_ref: "wireguard:7", protocol_type: "wireguard", protocol_label: "WireGuard",
  local_node_id: 1, peer_node_id: 2, local_interface_id: 7, peer_interface_id: 8,
  local_interface_name: "wg-west", peer_interface_name: "wg-east", local_status: "running", peer_status: "running",
  middleware_type: null, local_monitor: summary, peer_monitor: null,
};

describe("节点目录", () => {
  const nodes = [
    node(1, { name: "EDGE", endpoint_ips: ["192.0.2.5", "FD00::1"], internal_ipv4s: ["10.20.0.1/32"], region: "华南" }),
    node(2, { status: "offline", region: " 华南 " }), node(3, { status: "unknown", region: "  " }),
  ];
  it("可按名称、地域、额外入口和固定内网地址过滤，保留在线统计", () => {
    for (const query of [" edge ", "fd00::1", "10.20.0"]) {
      expect(filterNodes(nodes, query, "all").groups[0].items).toEqual([nodes[0]]);
    }
    expect(filterNodes(nodes, "华南", "unavailable")).toEqual({
      count: 2, online: 1, groups: [{ region: "华南", items: [nodes[1]] }],
    });
    expect(filterNodes(nodes, "", "unavailable").groups.map((g) => g.region)).toEqual(["华南", "未设置地域"]);
    expect(nodeLocation(nodes[2])).toEqual("gateway");
    expect(nodes.map(isNodeSelectable)).toEqual([true, false, false]);
  });

  it("优先进入当前在线端，必要时改用另一端，不进入离线节点", () => {
    expect(preferredEnd(wg, nodes, 2)).toBe("local");
    expect(preferredEnd(wg, [node(1), node(2)], 2)).toBe("peer");
    expect(preferredEnd(wg, [node(2)], null)).toBe("peer");
    expect(preferredEnd(wg, nodes.slice(1), null)).toBeNull();
  });

  it("兼容旧版服务标识，不在 OpenWrt 上提供 wg-quick 扫描", () => {
    const openWrt = node(1, { agent_capabilities: ["service:openwrt-uci", "wg_quick_import"] });
    expect(nodeServiceManager(openWrt)).toBe("openwrt-uci");
    expect(nodeSupportsWgQuickImport(openWrt)).toBe(false);
    expect(nodeSupportsWgQuickImport({ ...openWrt, agent_platform: { service_manager: "systemd" } })).toBe(true);
  });
});

describe("链路概览及监测", () => {
  it("丢包按样本加权，延迟排除未响应或零样本的方向，列表和拓扑使用同一规则", () => {
    const failed = { ...summary, sample_count: 10, packet_loss: 1, last_latency_ms: null };
    const data = summarizeMonitors([summary, failed, null, { ...summary, sample_count: 0 }]);
    expect(data).toEqual({ latency: 3, readings: 1, loss: .1, samples: 100 });
    const link = { ...wg, peer_monitor: failed };
    expect(topologyEdgeSummary(groupTopologyEdges([link])[0])).toBe("3ms / 10.0%");
    expect(linkQuality(link).tone).toEqual("warning");
    expect(summarizeMonitors([null])).toMatchObject({ latency: null, loss: null, samples: 0 });
    expect(displayNumber(0)).toBe("0");
    expect(displayNumber(.003)).toBe("<0.01");
    expect(displayNumber(null)).toBe("—");
  });

  it("筛选协议和告警，支持按接口、对端节点和目标 IP 搜索，单方向缺失也可补配", () => {
    const map = nodeMap([node(1), node(2, { name: "上海" })]);
    const gre = { ...wg, id: "gre-10", protocol_type: "gre", protocol_label: "GRE", peer_monitor: { ...summary, packet_loss: .25 } };
    const links = [wg, gre];
    for (const text of ["上海", " WG-west ", "Fd42::2"]) expect(filterLinks(links, map, text, "all", "all")).toEqual(links);
    expect(filterLinks(links, map, "", "attention", "gre")).toEqual([gre]);
    expect(filterLinks(links, map, "", "attention", "wireguard")).toEqual([]);
    expect(filterLinks(links, map, "", "unmonitored", "all")).toEqual([wg]);
    expect(linkQuality({ ...wg, local_monitor: null }).label).toBe("未监测");
    expect(linkQuality({ ...wg, local_monitor: { ...summary, sample_count: 0 } }).label).toBe("等待采样");
  });

  it("相同数字 ID 的 WireGuard 和 GRE 分别读取接口和端点资源", () => {
    expect(monitorTarget("wireguard", 7, 1, "本端", "wg7").apiPath).toBe("/api/wireguard/configs/7/link-monitor");
    expect(monitorTarget("gre", 7, 1, "本端", "gre7").apiPath).toBe("/api/connection-endpoints/7/link-monitor");
  });

  it("推荐监测 IP 优先使用对端地址，手动连接忽略默认路由和网段", () => {
    const local: ConnectionEndpointItem = {
      id: 7, endpoint_ref: "gre:7", node_id: 1, node_name: null, role: "local", interface_name: "gre7",
      tunnel_ips: ["10.2.0.1/24"], mtu: 1476, routes: ["0.0.0.0/0", "::/0", "10.0.0.0/8", "192.0.2.1/32"],
      runtime_status: "running", protocol_config: {}, last_error: null, monitor_summary: null,
    };
    const item: ConnectionItem = {
      id: 3, connection_ref: "gre:3", protocol_type: "gre", protocol_label: "GRE", name: "gre7",
      source: "created", managed: true, status: "running", endpoints: [local], warnings: [],
    };
    expect(suggestedIp(item, "gre:7")).toBe("192.0.2.1");
    expect(suggestedIp(item, "wireguard:7")).toBe("");
    local.protocol_config.peer_tunnel_ips = ["fd42::8/64"];
    expect(suggestedIp(item, "gre:7")).toBe("fd42::8");
    item.endpoints.push({ ...local, id: 8, node_id: 2, endpoint_ref: "gre:8", tunnel_ips: ["10.2.0.2/24"] });
    expect(monitorTarget("gre", 7, 1, "本端", "gre7", item).suggestedIp).toBe("10.2.0.2");
  });
});
