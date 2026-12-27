import { describe, expect, it } from "vitest";
import {
  formatLatency,
  formatLoss,
  topologyEdgeReading,
  topologyEdgeTone,
  topologyOperationalLinks,
  topologySingleEdgeTone,
  type TopologyStateDisplayEdge,
  type TopologyStateEdge,
} from "./topologyState";

/** 构造一条用于状态测试的拓扑链路。 */
function link(overrides: Partial<TopologyStateEdge> = {}): TopologyStateEdge {
  return {
    local_status: "running",
    peer_status: "running",
    local_monitor: {
      last_latency_ms: 195,
      packet_loss: 0,
      sample_count: 10,
    },
    peer_monitor: {
      last_latency_ms: 195,
      packet_loss: 0,
      sample_count: 10,
    },
    ...overrides,
  };
}

/** 构造一条包含多条物理连接的拓扑聚合边。 */
function displayEdge(links: TopologyStateEdge[]): TopologyStateDisplayEdge {
  return {
    ...links[0],
    link_count: links.length,
    links,
  };
}

describe("拓扑链路状态", () => {
  it("将当前可达且 195ms、0% 丢包的链路标记为健康", () => {
    expect(topologySingleEdgeTone(link())).toBe("healthy");
  });

  it("将当前可达但存在历史丢包的链路标记为告警", () => {
    expect(
      topologySingleEdgeTone(
        link({
          local_monitor: { last_latency_ms: 2, packet_loss: 0.0033, sample_count: 300 },
          peer_monitor: { last_latency_ms: 2, packet_loss: 0, sample_count: 300 },
        }),
      ),
    ).toBe("warning");
  });

  it("将当前可达但延迟超过 300ms 的链路标记为告警", () => {
    expect(
      topologySingleEdgeTone(
        link({
          local_monitor: { last_latency_ms: 301, packet_loss: 0, sample_count: 1 },
          peer_monitor: { last_latency_ms: 301, packet_loss: 0, sample_count: 1 },
        }),
      ),
    ).toBe("warning");
  });

  it("将没有样本的链路标记为未知", () => {
    expect(
      topologySingleEdgeTone(
        link({
          local_monitor: { last_latency_ms: null, packet_loss: 0, sample_count: 0 },
          peer_monitor: null,
        }),
      ),
    ).toBe("unknown");
  });

  it("只有所有有样本方向最近一次都失败时才标记为断开", () => {
    expect(
      topologySingleEdgeTone(
        link({
          local_monitor: { last_latency_ms: null, packet_loss: 1, sample_count: 4 },
          peer_monitor: { last_latency_ms: null, packet_loss: 1, sample_count: 4 },
        }),
      ),
    ).toBe("critical");
  });

  it("一端失败一端成功时保留为告警而不是断开", () => {
    expect(
      topologySingleEdgeTone(
        link({
          local_monitor: { last_latency_ms: null, packet_loss: 0.5, sample_count: 2 },
          peer_monitor: { last_latency_ms: 8, packet_loss: 0, sample_count: 2 },
        }),
      ),
    ).toBe("warning");
  });

  it("多链路中健康线路优先于完全失败线路", () => {
    const healthy = link();
    const failed = link({
      local_monitor: { last_latency_ms: null, packet_loss: 1, sample_count: 3 },
      peer_monitor: { last_latency_ms: null, packet_loss: 1, sample_count: 3 },
    });
    const edge = displayEdge([healthy, failed]);

    expect(topologyEdgeTone(edge)).toBe("healthy");
    expect(topologyOperationalLinks(edge)).toEqual([healthy]);
    expect(topologyEdgeReading(edge).caption).toBe("2条链路 · 195ms / 0%");
  });

  it("多链路中告警线路优先于健康线路", () => {
    const healthy = link();
    const warning = link({
      local_monitor: { last_latency_ms: 301, packet_loss: 0, sample_count: 5 },
      peer_monitor: { last_latency_ms: 301, packet_loss: 0, sample_count: 5 },
    });
    const edge = displayEdge([healthy, warning]);

    expect(topologyEdgeTone(edge)).toBe("warning");
    expect(topologyOperationalLinks(edge)).toEqual([healthy, warning]);
  });

  it("多链路全部失败时标记为断开并保留失败摘要", () => {
    const failed = link({
      local_monitor: { last_latency_ms: null, packet_loss: 1, sample_count: 3 },
      peer_monitor: { last_latency_ms: null, packet_loss: 1, sample_count: 3 },
    });
    const edge = displayEdge([failed, { ...failed }]);

    expect(topologyEdgeTone(edge)).toBe("critical");
    expect(topologyOperationalLinks(edge)).toHaveLength(2);
    expect(topologyEdgeReading(edge).caption).toBe("2条链路 · -- / 100.0%");
    expect(topologyEdgeReading(edge).description).toBe("2条链路 · 不可达，无延迟读数，丢包率 100.0%");
  });

  it("没有样本且两端已关闭时显示灰色状态", () => {
    const stopped = link({
      local_status: "stopped",
      peer_status: "stopped",
      local_monitor: { last_latency_ms: null, packet_loss: 0, sample_count: 0 },
      peer_monitor: null,
    });
    const edge = displayEdge([stopped]);

    expect(topologyEdgeTone(edge)).toBe("inactive");
    expect(topologyEdgeReading(edge)).toEqual({ tone: "inactive", latency: null, caption: "已停用", description: "已停用" });
  });

  it("两端已关闭但仍在上报样本时保留监测摘要", () => {
    // WireGuard 隧道处于 stopped，监测却仍在采集样本（例如监测目标走
    // Tailscale 等其他通道），此时不能把真实监测数据屏蔽成灰色。
    const stopped = link({ local_status: "stopped", peer_status: "stopped" });
    const edge = displayEdge([stopped]);

    expect(topologyEdgeTone(edge)).toBe("healthy");
    expect(topologyEdgeReading(edge).caption).toBe("195ms / 0%");
  });

  it("两端已关闭且样本全部失败时标记为断开而不是灰色", () => {
    const stopped = link({
      local_status: "stopped",
      peer_status: "stopped",
      local_monitor: { last_latency_ms: null, packet_loss: 1, sample_count: 4 },
      peer_monitor: { last_latency_ms: null, packet_loss: 1, sample_count: 4 },
    });
    const edge = displayEdge([stopped]);

    expect(topologyEdgeTone(edge)).toBe("critical");
    expect(topologyEdgeReading(edge).caption).toBe("-- / 100.0%");
  });

  it("没有样本但两端未关闭时保持未知而不是灰色", () => {
    const running = link({
      local_monitor: { last_latency_ms: null, packet_loss: 0, sample_count: 0 },
      peer_monitor: null,
    });

    expect(topologySingleEdgeTone(running)).toBe("unknown");
  });
});

it("小于 1% 的丢包和亚毫秒延迟不会显示为零", () => {
  expect(formatLatency(0.2)).toBe("<1ms");
  expect(formatLoss(0)).toBe("0%");
  expect(formatLoss(0.0033)).toBe("0.33%");
  expect(formatLoss(0.00001)).toBe("<0.01%");
  expect(formatLoss(0.9998)).toBe(">99.9%");
});
