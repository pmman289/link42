import { expect, it } from "vitest";
import { acknowledgePurpose, filterPorts, insertPort, isPortResult, parsePortRange, portKey, scanReadings } from "./portInventoryState";
import type { PortInventoryEntry } from "./types";

const port: PortInventoryEntry = {
  id: 1, node_id: 2, protocol: "UDP", port: 51900, purpose: "WireGuard",
  source: "scan", detected_pid: "2301", detected_process: "wg", detected_source: "wg:wg0",
  created_at: "", updated_at: "",
};

it("检查范围上下界，拒绝倒序、空值、小数、科学计数法和十六进制", () => {
  expect(parsePortRange(" 1 ", "65535")).toEqual({ range_start: 1, range_end: 65535 });
  expect(parsePortRange("80", "80").range_end).toBe(80);
  for (const [a, b] of [["", "10"], ["1", "65536"], ["9","8"], ["0", "5"], ["0x50", "90"], ["1e2", "120"], ["1.0", "2"]]) {
    expect(() => parsePortRange(a, b)).toThrow("端口范围");
  }
});

it("仅按协议和端口识别占用，局部插入后维持与后端一致的排序", () => {
  const other: PortInventoryEntry = { ...port, id: 2, protocol: "TCP" };
  expect(portKey(port)).not.toBe(portKey(other));
  const old = [port];
  const entries = insertPort(insertPort(old, other), { ...port, id: 3, port: 8080 });
  expect(entries.map(({id}) => id)).toEqual([3, 2, 1]);
  expect(insertPort(entries, port)).toEqual(entries);
  expect(old).toEqual([port]);
});

it("按进程、用途、协议和来源搜索，等待中的保存不会移除当前编辑行", () => {
  for (const query of [" 51900", "udp", "2301", "扫描发现", "WG0", "wireguard"]) {
    expect(filterPorts([port], query)).toEqual([port]);
  }
  expect(filterPorts([port], "unknown")).toEqual([]);
  expect(filterPorts([port], "unknown", port.id)).toEqual([port]);
});

it("用途保存只移除对应版本的草稿，较新的编辑和显式清空均保留", () => {
  const drafts = { 1: "", 2: "new" };
  expect(acknowledgePurpose(drafts, 1, "old")).toBe(drafts);
  expect(acknowledgePurpose(drafts, 2, "older")).toBe(drafts);
  expect(acknowledgePurpose(drafts, 1, "")).toEqual({ 2: "new" });
});

it("节点结果中单条异常不会影响其他端口", () => {
  expect([{}, null, "n/a", port, { ...port, port: 0 }, { ...port, detected_process: {} }].filter(isPortResult)).toEqual([port]);
});

it("缺失来源、截断和超出请求范围的端口不会被解释为完整的空闲检查", () => {
  const range = parsePortRange("51900", "52000");
  expect(scanReadings({ ports: [] }, range)).toEqual({ readings: [], partial: false });
  for (const flag of ["partial", "truncated"]) {
    expect(scanReadings({ ports: [], [flag]: true }, range)).toEqual({ readings: [], partial: true });
  }
  const ports = [null, port, { ...port, port: 51899 }, { ...port, port: 52001 }];
  expect(scanReadings({ ports }, range)).toEqual({ readings: [port], partial: true });
  expect(() => scanReadings(null, range)).toThrow("端口列表无效");
});
