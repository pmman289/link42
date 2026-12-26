import type { PortInventoryEntry, PortScanResult } from "./types";

// 把端口台账来源转换成界面标签。
export function portSourceLabel(source: string | null | undefined): string {
  if (!source) return "手动登记";
  if (source === "manual") return "手动登记";
  if (source === "scan") return "扫描发现";
  if (source === "socket") return "系统监听";
  if (source.startsWith("wg:")) return `WireGuard：${source.slice(3)}`;
  if (source.startsWith("uci:")) return "OpenWrt 配置";
  if (source.startsWith("/")) return "配置文件";
  return source;
}


export function parsePortRange(from: string, to: string) {
  const port = (value: string) => /^\d+$/.test(value.trim()) ? Number(value) : NaN;
  const range_start = port(from);
  const range_end = port(to);
  if (!(range_start >= 1 && range_start <= range_end && range_end <= 65535)) {
    throw new Error("端口范围必须填写 1-65535，且起始端口不能大于结束端口");
  }
  return { range_start, range_end };
}

export function portKey({ protocol, port }: PortScanResult): string {
  return `${protocol}:${port}`;
}

/** 与主控查询顺序一致，保留原有记录的本地编辑状态。 */
export function insertPort(entries: PortInventoryEntry[], created: PortInventoryEntry) {
  return [...entries.filter((item) => item.id !== created.id), created].sort(
    (a, b) => a.port - b.port || a.protocol.localeCompare(b.protocol),
  );
}

export function filterPorts(entries: PortInventoryEntry[], search: string, editingId?: number) {
  const query = search.trim().toLowerCase();
  if (!query) return entries;
  return entries.filter((entry) => entry.id === editingId || [
    entry.port, entry.protocol, entry.purpose, entry.source, entry.detected_pid,
    entry.detected_source, entry.detected_process, portSourceLabel(entry.source),
    portSourceLabel(entry.detected_source || entry.source),
  ].some((value) => String(value ?? "").toLowerCase().includes(query)));
}

/** 保存上一版后保留用户刚输入的下一版，空字符串也是有效的清空操作。 */
export function acknowledgePurpose(drafts: Record<number, string>, id: number, sent: string) {
  if (drafts[id] !== sent) return drafts;
  const next = { ...drafts };
  delete next[id];
  return next;
}


/** Agent 结果可能来自不同版本，异常字段不能使整个台账无法打开。 */
export function isPortResult(value: unknown): value is PortScanResult {
  if (value == null || typeof value !== "object") return false;
  const item = value as Partial<PortScanResult>;
  return (item.protocol === "TCP" || item.protocol === "UDP")
    && typeof item.port === "number" && Number.isInteger(item.port) && item.port >= 1 && item.port <= 65535
    && [item.source, item.detected_pid, item.detected_process, item.detected_source, item.purpose]
      .every((field) => field == null || typeof field === "string");
}

/** 兼容旧 Agent 只报告 truncated。只允许登记当前请求区间里的有效记录。 */
export function scanReadings(result: Record<string, unknown> | null, range: ReturnType<typeof parsePortRange>) {
  if (!Array.isArray(result?.ports)) throw new Error("节点返回的端口列表无效");
  const readings = result.ports.filter(isPortResult).filter(({ port }) => (
    range.range_start <= port && port <= range.range_end
  ));
  const partial = Boolean(result.partial || result.truncated) || readings.length !== result.ports.length;
  return { readings, partial };
}
