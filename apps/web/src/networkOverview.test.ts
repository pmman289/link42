import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { NetworkOverview } from "./NetworkOverview";
import { NetworkStats } from "./NetworkStats";
import NodeWorkspace from "./NodeWorkspace";
import { displayNumber, filterLinks, filterNodes, isNodeSelectable, linkQuality, nodeLocation, nodeMap, preferredEnd } from "./networkOverview";
import { monitorTarget, suggestedIp } from "./monitorTarget";
import { nodeServiceManager, nodeSupportsWgQuickImport } from "./nodePlatform";
import { groupTopologyEdges, liveReading, probeReading, summarizeMonitors, topologyEdgeReading, topologyEdgeTone } from "./topologyState";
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
  it("按地域自动归并，原始地名和组名都可搜索", () => {
    const items = [node(1, { region: "广州" }), node(2, { region: " 深圳 ", status: "offline" })];
    expect(filterNodes(items, "内地", "all")).toEqual({ count: 2, online: 1, groups: [{ region: "内地", items }] });
    expect(filterNodes(items, "深圳", "unavailable").groups).toEqual([{ region: "内地", items: [items[1]] }]);
    expect(filterNodes([node(3, { region: "Tokyo" })], "东京", "all").groups[0].region).toBe("日本");
  });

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
  it("概览圆环保留暂停和未知链路的份额，单个有效读数不生成趋势图", () => {
    const nodes = [node(1), node(2, { status: "offline" })];
    const edges = [
      wg, { ...wg, local_monitor: null }, { ...wg, local_monitor: { ...summary, enabled: false } },
      { ...wg, local_monitor: { ...summary, sample_count: 0 } },
    ];
    const stats = renderToStaticMarkup(createElement(NetworkStats, { nodes, edges }));
    expect(stats).toContain(">50%</text>");
    expect(stats).toContain(">25%</text>");
    expect(stats).toContain("1 条正常，3 条未采样或已停用");
    expect(stats).not.toMatch(/metricGraph|statAlert/);
  });

  it("方向过多时小图按组保留峰值，末组的对端丢包仍出现在统计和告警里", () => {
    const edges = Array.from({ length: 16 }, (_, i) => ({
      ...wg, id: "wg-" + i, peer_monitor: { ...summary, packet_loss: i === 15 ? .4 : 0 },
    }));
    const stats = renderToStaticMarkup(createElement(NetworkStats, {
      nodes: [node(1), node(2)], edges, showAlerts: () => {},
    }));
    const graphs = Array.from(stats.matchAll(/<svg class="metricGraph"[^>]*>(.*?)<\/svg>/g), (m) => m[1]);
    expect(graphs).toHaveLength(2);
    expect(graphs[0].match(/<circle /g)).toHaveLength(16);
    const heights = Array.from(graphs[1].matchAll(/<rect [^>]*height="([\d.]+)"/g), (m) => Number(m[1]));
    expect(heights).toHaveLength(16);
    expect(heights.slice(0, 15)).toEqual(Array(15).fill(0));
    expect(heights[15]).toBeGreaterThan(0);
    expect(stats).toContain("查看 1 条需关注的链路");
    expect(stats).toContain(">1.3</span>");
  });

  it("概览及节点连接不展示暂停前的读数或告警，方向列表显示真实的无计时成功结果", () => {
    const nodes = [node(1), node(2)];
    const paused: LinkMonitorSummary = {
      ...summary, enabled: false, status: "critical", last_latency_ms: 555, packet_loss: .9,
    };
    const edge = {
      ...wg, local_monitor: paused, peer_monitor: { ...summary, last_success: true, last_latency_ms: null },
    };
    const noop = () => {};
    const overview = renderToStaticMarkup(createElement(NetworkOverview, {
      nodes, topology: { nodes, edges: [edge] }, showMonitoring: true, canvas: null,
      onMonitorView: noop, onAdd: noop, onNodes: noop, configure: noop, monitor: noop,
    }));
    expect(overview).toContain("已暂停");
    expect(overview).toContain("可达");
    expect(overview).not.toMatch(/555|90\.0%|条需关注|不可达|无响应|等待采样/);
    const workspace = renderToStaticMarkup(createElement(NodeWorkspace, {
      node: nodes[0], system: "Linux", allowManaged: true, loading: false, readError: "", retry: noop, pluginCount: 0,
      canOpenPlugins: false, importMessage: "", candidates: [], expanded: false, scanning: false, pending: () => false,
      toggleCandidates: noop, onImport: noop, onScan: noop, onBack: noop, onEdit: noop, onPlugins: noop,
      onManual: noop, onManaged: noop, onConfigure: noop, onMonitor: noop,
      connections: [{
        id: 7, connection_ref: "wireguard:7", protocol_type: "wireguard", protocol_label: "WireGuard", name: "wg-west",
        source: "created", managed: true, status: "running", warnings: [], endpoints: [{
          id: 7, endpoint_ref: "wireguard:7", node_id: 1, node_name: null, role: "local", interface_name: "wg-west",
          tunnel_ips: [], routes: [], mtu: null, runtime_status: "running", protocol_config: {},
          last_error: null, monitor_summary: paused,
        }],
      }],
    }));
    expect(workspace).toContain("已暂停");
    expect(workspace).not.toMatch(/555ms|90\.0%|connectionMonitor critical|等待采样/);
  });

  it("暂停方向保留入口，忽略旧指标，不触发告警或遮蔽其他线路的故障", () => {
    const paused = { ...summary, enabled: false, packet_loss: .5, last_latency_ms: 500 };
    const single = { ...wg, local_monitor: paused };
    const both = { ...single, peer_monitor: paused };
    const active = { ...single, peer_monitor: summary };
    const down = { ...wg, local_monitor: { ...summary, last_success: false, packet_loss: 1, last_latency_ms: null } };
    expect(liveReading(paused)).toBeNull();
    expect(linkQuality(single).label).toBe("已暂停");
    expect(linkQuality(both).label).toBe("已暂停");
    expect(linkQuality(active).label).toBe("正常");
    expect(linkQuality({ ...single, peer_monitor: { ...summary, sample_count: 0 } }).label).toBe("等待采样");
    expect(topologyEdgeReading(groupTopologyEdges([single])[0]).caption).toBe("已暂停");
    expect(topologyEdgeReading(groupTopologyEdges([active])[0]).caption).toBe("3ms / 0%");
    expect(topologyEdgeTone(groupTopologyEdges([single, down])[0])).toBe("critical");
    expect(summarizeMonitors([paused, summary])).toEqual({ latency: 3, loss: 0, readings: 1, samples: 90 });
    expect(filterLinks([single, both, active], new Map(), "", "attention", "all")).toEqual([]);
    expect(filterLinks([single, both, active], new Map(), "", "unmonitored", "all")).toEqual([single]);
  });

  it("区分可达但未计时与失败，兼容旧主控的缺失字段", () => {
    const legacy = { ...summary, last_latency_ms: null };
    const ok = { ...legacy, last_success: true };
    const quality = (local_monitor: LinkMonitorSummary) => linkQuality({ ...wg, local_monitor }).tone;
    expect(quality(ok)).toBe("healthy");
    expect(quality(legacy)).toBe("healthy");
    expect(probeReading(ok)).toBe("可达");
    expect(probeReading(legacy)).toBe("可达");
    expect(probeReading({ ...ok, last_latency_ms: 0 })).toBe("0ms");
    expect(summarizeMonitors([ok])).toEqual({ latency: null, readings: 0, loss: 0, samples: 90 });
    const mixed = { ...legacy, packet_loss: .2 };
    expect(quality(mixed)).toBe("warning");
    expect(quality({ ...mixed, last_success: true })).toBe("warning");
    expect(quality({ ...mixed, last_success: false })).toBe("critical");
    expect(quality({ ...legacy, packet_loss: 1 })).toBe("critical");
    expect(probeReading(mixed)).toBe("--");
    expect(probeReading({ ...mixed, last_success: false })).toBe("无响应");
  });

  it("丢包按样本加权，延迟排除未响应或零样本的方向，列表和拓扑使用同一规则", () => {
    const failed = { ...summary, sample_count: 10, packet_loss: 1, last_latency_ms: null };
    const data = summarizeMonitors([summary, failed, null, { ...summary, sample_count: 0 }]);
    expect(data).toEqual({ latency: 3, readings: 1, loss: .1, samples: 100 });
    const link = { ...wg, peer_monitor: failed };
    expect(topologyEdgeReading(groupTopologyEdges([link])[0]).caption).toBe("3ms / 10.0%");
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
