import { describe, expect, it } from "vitest";
import { linkMonitorFormRule } from "./formRules";
import { validateFormData } from "./formValidation";
import { monitorConflict, monitorRequest, monitorSnapshot, monitorTarget } from "./monitorTarget";
import type { LinkMonitor } from "./types";

const initial = {
  id: 71, name: "跨区隧道", target_host: "fd42::2", interval_seconds: 62, retention_days: 16, enabled: true,
};

function monitorForm() {
  const values = new FormData();
  values.set("name", initial.name);
  values.set("target_host", initial.target_host);
  values.set("interval_seconds", String(initial.interval_seconds));
  values.set("retention_days", String(initial.retention_days));
  values.set("enabled", "on");
  return values;
}

describe("链路监测设置", () => {
  const wireguard = monitorTarget("wireguard", 7, 1, "node-a", "east");
  const item: LinkMonitor = {
    ...initial, node_id: 1, interface_id: 7, connection_endpoint_id: null,
    last_checked_at: null, next_due_at: null, summary: null,
  };

  it("同一监测的定时采样不改变配置版本，配置修改与实例替换分别失效", () => {
    const token = (instance: string, settings: string) => `1.${instance.repeat(64)}.${settings.repeat(64)}`;
    const first = monitorSnapshot(wireguard, item, token("a", "b"));
    const sampled = monitorSnapshot(wireguard, { ...item, last_checked_at: "2026-01-01" }, first.revision);
    const updated = monitorSnapshot(wireguard, { ...item, enabled: false }, token("a", "c"));
    const replaced = monitorSnapshot(wireguard, item, token("d", "b"));
    expect(sampled.version).toBe(first.version);
    expect(updated.version).not.toBe(first.version);
    expect(updated.instance).toBe(first.instance);
    expect(replaced.instance).not.toBe(first.instance);
    expect(monitorSnapshot(wireguard, item, null).instance).not.toBe(first.instance);
    expect(monitorSnapshot(wireguard, { ...item, target_host: "fd42::3" }, null).instance)
      .not.toBe(monitorSnapshot(wireguard, item, null).instance);
  });

  it("拒绝方向、协议、节点、监测和摘要混用", () => {
    const gre = monitorTarget("gre", 7, 1, "node-a", "east");
    const endpoint = { ...item, interface_id: null, connection_endpoint_id: 7 };
    expect(monitorSnapshot(gre, endpoint, null).monitor).toBe(endpoint);
    expect(() => monitorSnapshot(wireguard, endpoint, null)).toThrow();
    expect(() => monitorSnapshot(gre, item, null)).toThrow();
    expect(() => monitorSnapshot(wireguard, { ...item, node_id: 2 }, null)).toThrow();
    expect(() => monitorSnapshot(wireguard, { ...item, interface_id: 8 }, null)).toThrow();
    expect(() => monitorSnapshot(wireguard, { ...item, connection_endpoint_id: 7 }, null)).toThrow();
    expect(() => monitorSnapshot(wireguard, null, `2.${"a".repeat(64)}.empty`)).toThrow();
    expect(() => monitorSnapshot(wireguard, item, `1.${"a".repeat(64)}.empty`)).toThrow();
    expect(() => monitorSnapshot(wireguard, null, `1.${"a".repeat(64)}.${"b".repeat(64)}`)).toThrow();
    const summary = {
      monitor_id: item.id, target_host: item.target_host, status: "unknown" as const,
      last_latency_ms: null, avg_latency_ms: null, min_latency_ms: null, max_latency_ms: null,
      jitter_ms: null, packet_loss: 0, stability_score: 0, sample_count: 0, last_checked_at: null,
    };
    expect(() => monitorSnapshot(wireguard, item, null, { ...summary, monitor_id: 53 })).toThrow();
    expect(() => monitorSnapshot(wireguard, { ...item, summary: { ...summary, target_host: "fd42::3" } }, null)).toThrow();
  });

  it("应用不同字段的并发修改，拒绝覆盖同一字段的第三种值", () => {
    const other = { ...initial, retention_days: 12 };
    expect(monitorConflict(initial, other, { interval_seconds: 15 })).toBe(false);
    expect(monitorConflict(initial, other, { retention_days: 12 })).toBe(false);
    expect(monitorConflict(initial, other, { retention_days: 8 })).toBe(true);
  });

  it("使用协议对应的方向资源新建，可选择任意合法保留期并自定义名称", () => {
    const values = monitorForm();
    for (const protocol of ["gre", "wireguard"]) {
      const target = monitorTarget(protocol, 7, 1, "node-a", "east");
      const request = monitorRequest(target.apiPath, values);
      expect(request.method).toBe("POST");
      expect(request.path).toBe(protocol === "gre" ? "/api/connection-endpoints/7/link-monitor" :
        "/api/wireguard/configs/7/link-monitor");
      expect(request.settings).toEqual({
        name: initial.name, target_host: initial.target_host, interval_seconds: 62, retention_days: 16, enabled: true,
      });
    }
  });

  it("暂停仅更新 enabled，不会覆盖已有名称、保留期与监测地址", () => {
    const values = monitorForm();
    values.set("name", "");
    values.delete("enabled");
    expect(monitorRequest("/api/not-used", values, initial)).toEqual({
      path: "/api/link-monitors/71", method: "PATCH", settings: { enabled: false },
    });
    values.set("name", " 线路 A ");
    values.set("retention_days", "43");
    expect(monitorRequest("", values, initial).settings).toEqual({ enabled: false, name: "线路 A", retention_days: 43 });
  });

  it("校验完整的时间区间、作用域与名称限制", () => {
    const values = monitorForm();
    const issues = () => validateFormData(values, linkMonitorFormRule, undefined);
    for (let days = 1; days <= 90; days += 1) {
      values.set("retention_days", String(days));
      expect(issues()).toEqual([]);
    }
    for (const invalid of ["0", "91", "2.5", ""]) {
      values.set("retention_days", invalid);
      expect(issues()[0].field).toBe("retention_days");
    }
    values.set("target_host", "fe80::1%..");
    values.set("name", "a".repeat(81));
    values.set("interval_seconds", "301");
    expect(issues().map((issue) => issue.field)).toEqual(["name", "target_host", "interval_seconds", "retention_days"]);
  });
});
