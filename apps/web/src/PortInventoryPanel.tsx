import { useEffect, useLayoutEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { Check, ListChecks, Plus, Radar, RefreshCw, SlidersHorizontal, Trash2 } from "lucide-react";
import { api, apiWithRevision, authRequests, revisionHeaders } from "./api";
import { formatUserError } from "./errors";
import { Field } from "./Fields";
import { portInventoryEntryFormRule } from "./formRules";
import { prepareForm } from "./formValidation";
import type { LatestWrites } from "./latestWrites";
import { acknowledgePurpose, filterPorts, insertPort, parsePortRange, portKey, portSourceLabel, scanReadings } from "./portInventoryState";
import { StaleRequestError } from "./requestGeneration";
import type { AgentTaskStatus, PortInventory, PortInventoryEntry, PortInventorySetting, PortScanResult, Toast } from "./types";

type Props = {
  nodeId: number;
  nodeRevision?: string | null;
  available: boolean;
  writes: LatestWrites<string>;
  saving: boolean;
  onDirtyChange: (dirty: boolean) => void;
  execute: (payload: Record<string, unknown>) => Promise<AgentTaskStatus | undefined>;
  notify: (type: Toast["type"], text: string) => void;
  runAction: (action: () => Promise<void>, key?: string) => Promise<void>;
  actionPending: (key: string) => boolean;
};

const PAGE_SIZE = 10;
type InventoryField = "range" | "create" | number | `delete:${number}` | `add:${string}`;

export default function PortInventoryPanel({
  nodeId, nodeRevision, available, writes, saving, onDirtyChange, execute, notify, runAction, actionPending,
}: Props) {
  const base = `/api/nodes/${nodeId}/port-inventory`;
  const active = useRef(false);
  const [attempt, setAttempt] = useState(0);
  const [loadError, setLoadError] = useState("");
  const [entries, setEntries] = useState<PortInventoryEntry[] | null>(null);
  const [editingId, setEditingId] = useState<number>();
  const [deleteId, setDeleteId] = useState<number>();
  const [drafts, setDrafts] = useState<Record<number, string>>({});
  // 同一行的连续编辑按队列串行提交，后一次使用上一次实际保存的版本。
  const revisions = useRef(new Map<number, string | null | undefined>());
  const rangeRevision = useRef<string | null>(null);
  const submitted = useRef(new Map<number, { purpose: string }>());
  const [failures, setFailures] = useState<Partial<Record<InventoryField, string>>>({});
  const [savedRange, setSavedRange] = useState({ start: "", end: "" });
  const [rangeDraft, setRangeDraft] = useState(savedRange);
  const [manualDirty, setManualDirty] = useState(false);
  const [portSearch, setPortSearch] = useState("");
  const [page, setPage] = useState(1);
  const [portScanResults, setPortScanResults] = useState<PortScanResult[] | null>(null);
  const [partial, setPartial] = useState(false);
  const dirty = rangeDraft.start !== savedRange.start || rangeDraft.end !== savedRange.end
    || manualDirty || Object.keys(drafts).length > 0;
  useLayoutEffect(() => onDirtyChange(dirty), [dirty, onDirtyChange]);

  function acceptRange(setting: PortInventorySetting) {
    const range = { start: String(setting.range_start ?? ""), end: String(setting.range_end ?? "") };
    setSavedRange(range);
    setRangeDraft(range);
  }

  useEffect(() => {
    let cancelled = false;
    active.current = true;
    async function load() {
      // 节点被移除等情况会强制卸载面板，重开时先等待先前的写入。
      await writes.flush();
      if (cancelled) return;
      const { data, revision } = await apiWithRevision<PortInventory>(base, { headers: revisionHeaders(nodeRevision) });
      if (cancelled) return;
      rangeRevision.current = revision;
      revisions.current.clear();
      setEntries(data.entries);
      acceptRange(data.setting);
    }
    void load().catch((error) => {
      if (!cancelled && !(error instanceof StaleRequestError)) setLoadError(formatUserError(error));
    });
    return () => { cancelled = true; active.current = false; };
  }, [attempt, base, nodeRevision, writes]);

  const keys = useMemo(() => new Set(entries?.map(portKey)), [entries]);
  const filteredPortEntries = useMemo(() => filterPorts(entries ?? [], portSearch, editingId), [entries, portSearch, editingId]);
  const pageCount = Math.max(1, Math.ceil(filteredPortEntries.length / PAGE_SIZE));
  const currentPage = Math.min(pageCount, page);
  const pagedPortEntries = filteredPortEntries.slice((currentPage - 1) * PAGE_SIZE, currentPage * PAGE_SIZE);
  const busy = (key: string) => actionPending(`${base}:${key}`);
  const run = (key: string, action: () => Promise<void>) => void runAction(action, `${base}:${key}`);
  const rangeBusy = busy("range") || busy("scan");

  function clearFailure(field: InventoryField) {
    setFailures((current) => {
      if (!current[field]) return current;
      const next = { ...current };
      delete next[field];
      return next;
    });
  }

  // 表单输入只在成功后清空。错误保留在对应控件旁，用户可以核对后重试。
  async function writeInventory(field: InventoryField, url: string, label: string, write: () => Promise<void>) {
    clearFailure(field);
    const currentSession = authRequests.capture();
    try {
      await writes.save(url, async () => {
        // 同一行的下一次修改可能在等待时遇到会话失效。
        currentSession();
        await write();
      });
    } catch (error) {
      if (!active.current || error instanceof StaleRequestError) throw error;
      const hasInput = typeof field === "number" || field === "create" || field === "range";
      const message = `${label}失败${hasInput ? "，已保留输入" : ""}。${formatUserError(error)}`;
      setFailures((current) => ({ ...current, [field]: message }));
      throw new Error(message);
    }
  }

  function changePage(next: number) {
    if (writes.size()) return;
    setPage(next);
    setDeleteId(undefined);
  }

  async function scan() {
    if (!available) return;
    const range = parsePortRange(rangeDraft.start, rangeDraft.end);
    resetResults();
    const task = await execute(range);
    if (task?.status !== "succeeded" || !active.current) return;
    const { readings, partial } = scanReadings(task.result, range);
    setPartial(partial);
    setPortScanResults(readings);
    notify(partial ? "info" : "success", `${partial ? "扫描结果不完整" : "扫描完成"}，收到 ${readings.length} 条占用记录。`);
  }

  async function saveRange() {
    const range = parsePortRange(rangeDraft.start, rangeDraft.end);
    await writeInventory("range", `${base}/range`, "保存端口范围", async () => {
      const saved = await apiWithRevision<PortInventorySetting>(`${base}/range`, {
        method: "PUT", headers: revisionHeaders(rangeRevision.current), body: JSON.stringify(range),
      });
      if (!active.current) return;
      rangeRevision.current = saved.revision;
      acceptRange(saved.data);
    });
    if (!active.current) return;
    notify("success", "端口范围已保存。");
    if (available && window.confirm("端口范围已保存，是否立即扫描该范围内正在监听的端口？")) await scan();
  }

  function resetResults() {
    setPortScanResults(null);
    setPartial(false);
  }

  function editRange(field: "start" | "end", value: string) {
    clearFailure("range");
    resetResults();
    setRangeDraft((current) => ({ ...current, [field]: value }));
  }

  async function addEntry(entry: PortScanResult, manual = false) {
    const url = `${base}/new/${portKey(entry)}`;
    if (writes.has(url)) throw new Error(`${entry.protocol} ${entry.port} 正在登记，请稍候。`);
    const label = manual ? "添加端口条目" : `登记 ${entry.protocol} ${entry.port} 记录`;
    await writeInventory(manual ? "create" : `add:${portKey(entry)}`, url, label, async () => {
      const created = await api<PortInventoryEntry>(`${base}/entries`, {
        method: "POST", headers: revisionHeaders(nodeRevision),
        body: JSON.stringify({
          protocol: entry.protocol, port: entry.port, purpose: entry.purpose || "", source: entry.source || "manual",
          detected_process: entry.detected_process, detected_pid: entry.detected_pid, detected_source: entry.detected_source,
        }),
      });
      if (!active.current) return;
      setEntries((current) => insertPort(current ?? [], created));
      notify("success", "端口条目已添加。");
    });
  }

  function editManualEntry(event: FormEvent<HTMLFormElement>) {
    const form = new FormData(event.currentTarget);
    clearFailure("create");
    setManualDirty(form.get("protocol") !== "TCP" || !!form.get("port") || !!form.get("purpose"));
  }

  function addManualEntry(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const element = event.currentTarget;
    const form = prepareForm(element, portInventoryEntryFormRule, notify);
    if (!form) return;
    run("create", async () => {
      const protocol = form.get("protocol") === "UDP" ? "UDP" : "TCP";
      await addEntry({ protocol, port: Number(form.get("port")), purpose: String(form.get("purpose") || "").trim() }, true);
      element.reset();
      setManualDirty(false);
    });
  }

  function savePurpose(entry: PortInventoryEntry, purpose: string) {
    const url = `${base}/entries/${entry.id}`;
    if (drafts[entry.id] === undefined) return;
    if (writes.has(url) && submitted.current.get(entry.id)?.purpose === purpose) return;
    if (purpose === entry.purpose && !writes.has(url)) {
      clearFailure(entry.id);
      setDrafts((current) => acknowledgePurpose(current, entry.id, purpose));
      return;
    }
    const version = { purpose };
    submitted.current.set(entry.id, version);
    void runAction(() => writeInventory(entry.id, url, `保存 ${entry.protocol} ${entry.port} 用途`, async () => {
      const headers = revisionHeaders(revisions.current.get(entry.id) ?? entry.revision);
      const updated = await api<PortInventoryEntry>(url, { method: "PATCH", headers, body: JSON.stringify({ purpose }) });
      revisions.current.set(entry.id, updated.revision);
      setEntries((current) => current?.map((item) => item.id === entry.id ? updated : item) ?? null);
      if (submitted.current.get(entry.id) === version) {
        setDrafts((current) => acknowledgePurpose(current, entry.id, purpose));
      }
    })).finally(() => {
      if (submitted.current.get(entry.id) === version) submitted.current.delete(entry.id);
    });
  }

  function deleteEntry({ id, protocol, port, revision }: PortInventoryEntry) {
    const url = `${base}/entries/${id}`;
    if (writes.has(url)) return;
    const key = `delete:${id}` as const;
    run(key, () => writeInventory(key, url, `删除 ${protocol} ${port} 记录`, async () => {
      await api(url, { method: "DELETE", headers: revisionHeaders(revisions.current.get(id) ?? revision) });
      revisions.current.delete(id);
      if (!active.current) return;
      setDeleteId(undefined);
      clearFailure(id);
      setEntries((current) => current?.filter((item) => item.id !== id) ?? null);
      setDrafts((current) => {
        const next = { ...current };
        delete next[id];
        return next;
      });
      notify("success", "端口条目已删除。");
    }));
  }

  if (loadError) return (
    <div className="empty" role="alert">
      {loadError} <button type="button" onClick={() => { setLoadError(""); setAttempt(attempt + 1); }}>重试</button>
    </div>
  );
  if (!entries) return <div className="empty" role="status">正在读取端口台账...</div>;

  return (
    <div className="portInventoryPlugin">
      <section className="portInventoryPanel">
        <div className="portInventoryPanelHeader">
          <div>
            <h3><SlidersHorizontal size={17} />端口范围</h3>
            <p>范围为 1–65535，结束端口不能小于起始端口。</p>
          </div>
          <span className={available ? "portInventoryState ready" : "portInventoryState"}>
            {available ? "可扫描" : "不可扫描"}
          </span>
        </div>
        <div className="portInventoryRange">
          <Field label="起始端口" requiredMark>
            <input disabled={rangeBusy} value={rangeDraft.start} onChange={(event) => editRange("start", event.currentTarget.value)} placeholder="23000" inputMode="numeric" />
          </Field>
          <Field label="结束端口" requiredMark>
            <input disabled={rangeBusy} value={rangeDraft.end} onChange={(event) => editRange("end", event.currentTarget.value)} placeholder="23099" inputMode="numeric" />
          </Field>
          <div className="portInventoryActions">
            <button type="button" disabled={rangeBusy} onClick={() => run("range", saveRange)}>
              <Check size={16} /> 保存范围
            </button>
            <button
              type="button"
              className="secondary"
              disabled={!available || rangeBusy}
              onClick={() => run("scan", scan)}
            >
              <RefreshCw size={16} /> {busy("scan") ? "扫描中" : "扫描占用"}
            </button>
          </div>
        </div>
        {failures.range && <div className="syncIssue" role="alert">{failures.range}</div>}
      </section>

      {partial && <p role="status">扫描结果不完整。未列出的端口仍可能被占用，请核对节点的监听工具、配置文件权限或缩小扫描范围。</p>}
      {portScanResults && (
        <section className="portInventoryPanel">
          <div className="portInventoryPanelHeader">
            <div>
              <h3><Radar size={17} />扫描结果</h3>
              <p>{portScanResults.length ? "选择要登记的占用端口，扫描不会自动修改台账。" : "本次扫描未返回占用记录。"}</p>
            </div>
            <span className="portInventoryCount">{portScanResults.length} 个</span>
          </div>
          <div className="portInventoryList">
            {portScanResults.map((result, index) => {
              // 判断扫描结果是否已经登记在端口台账中。
              const exists = keys.has(portKey(result));
              const key = `add:${portKey(result)}` as const;
              return (
                <div className="portInventoryScanRow" key={`${portKey(result)}-${index}`}>
                  <div className="portInventoryPort">
                    <span>{result.protocol}</span>
                    <strong>{result.port}</strong>
                  </div>
                  <div className="portInventoryMeta">
                    <strong>{result.detected_process || "未知进程"}</strong>
                    <small>{portSourceLabel(result.detected_source || "socket")}</small>
                  </div>
                  <button
                    type="button"
                    className="secondary"
                    disabled={exists || busy(key) || writes.has(`${base}/new/${portKey(result)}`)}
                    onClick={() => run(key, () => addEntry(result))}
                  >
                    <Plus size={15} /> {exists ? "已登记" : "登记"}
                  </button>
                  {!exists && failures[key] && <div className="syncIssue" role="alert">{failures[key]}</div>}
                </div>
              );
            })}
          </div>
        </section>
      )}

      <section className="portInventoryPanel">
        <div className="portInventoryPanelHeader">
          <div>
            <h3><ListChecks size={17} />端口记录 <span className="portInventoryCount">{filteredPortEntries.length} 条</span></h3>
            <p>点击用途即可编辑。按回车或移开焦点保存，按 Esc 撤销输入。</p>
          </div>
          <input className="portInventorySearch" aria-label="搜索端口台账" value={portSearch} type="search" disabled={saving}
            onChange={(event) => { setPortSearch(event.currentTarget.value); changePage(1); }} placeholder="搜索端口、用途、来源" />
        </div>
        <form className="portInventoryEntryForm" onChange={editManualEntry} onSubmit={addManualEntry}>
          <select name="protocol" disabled={busy("create")} defaultValue="TCP" aria-label="传输协议" title="选择该端口使用 TCP 还是 UDP">
            <option value="TCP">TCP</option>
            <option value="UDP">UDP</option>
          </select>
          <input name="port" disabled={busy("create")} placeholder="端口号" inputMode="numeric" aria-label="端口号" required />
          <input name="purpose" disabled={busy("create")} maxLength={255} placeholder="用途，例如 WireGuard" aria-label="端口用途" />
          <button type="submit" disabled={busy("create")}><Plus size={16} /> 添加条目</button>
        </form>
        {failures.create && <div className="syncIssue" role="alert">{failures.create}</div>}
        <div className="portInventoryList">
          {filteredPortEntries.length > 0 && (
            <div className="portInventoryListHead">
              <span>端口</span>
              <span>用途</span>
              <span>来源</span>
              <span />
            </div>
          )}
          {filteredPortEntries.length === 0 ? (
            <div className="empty">{portSearch.trim() ? "没有匹配的端口记录。" : "暂无端口记录。"}</div>
          ) : pagedPortEntries.map((entry) => {
            const url = `${base}/entries/${entry.id}`;
            const deleting = `delete:${entry.id}` as const;
            const rowBusy = writes.has(url) || busy(deleting);
            return (
              <div className="portInventoryRow" key={entry.id}>
                <div className="portInventoryPort">
                  <span>{entry.protocol}</span>
                  <strong>{entry.port}</strong>
                </div>
                <input
                  aria-label={`${entry.protocol} ${entry.port} 端口用途`}
                  aria-describedby={failures[entry.id] ? `purpose-error-${entry.id}` : undefined}
                  maxLength={255}
                  disabled={busy(deleting)}
                  value={drafts[entry.id] ?? entry.purpose}
                  onChange={(event) => {
                    const purpose = event.currentTarget.value;
                    setDrafts((current) => ({ ...current, [entry.id]: purpose }));
                  }}
                  onKeyDown={(event) => {
                    if (event.nativeEvent.isComposing) return;
                    if (event.key === "Escape" && drafts[entry.id] !== undefined) {
                      event.preventDefault();
                      // 已提交的请求不能撤销，但可撤回此后尚未提交的编辑。
                      const sent = submitted.current.get(entry.id);
                      if (sent) {
                        setDrafts((current) => ({ ...current, [entry.id]: sent.purpose }));
                        return;
                      }
                      clearFailure(entry.id);
                      const purpose = event.currentTarget.value;
                      setDrafts((current) => acknowledgePurpose(current, entry.id, purpose));
                    }
                    if (event.key === "Enter") event.currentTarget.blur();
                  }}
                  onFocus={() => setEditingId(entry.id)}
                  onBlur={(event) => {
                    setEditingId(undefined);
                    savePurpose(entry, event.currentTarget.value);
                  }}
                  placeholder="填写用途"
                />
                <div className="portInventoryMeta">
                  <strong>{entry.detected_process || portSourceLabel(entry.detected_source || entry.source)}</strong>
                  {entry.detected_process && <small>{portSourceLabel(entry.detected_source || entry.source)}</small>}
                </div>
                <button
                  type="button"
                  className="iconButton portDelete"
                  title="删除记录"
                  aria-label={`删除 ${entry.protocol} ${entry.port} 记录`}
                  aria-expanded={deleteId === entry.id}
                  disabled={rowBusy}
                  onClick={() => setDeleteId(deleteId === entry.id ? undefined : entry.id)}
                >
                  <Trash2 size={16} />
                </button>
                {failures[entry.id] && <div className="syncIssue" role="alert" id={`purpose-error-${entry.id}`}>
                  {failures[entry.id]} 核对后可在用途框按回车重试，或按 Esc 撤销。
                </div>}
                {deleteId === entry.id && (
                  <div className="portDeleteConfirm">
                    <span>删除 {entry.protocol} {entry.port} 的台账记录？</span>
                    <button type="button" className="secondary" disabled={busy(deleting)} onClick={() => setDeleteId(undefined)}>取消</button>
                    <button type="button" className="danger" disabled={rowBusy} onClick={() => deleteEntry(entry)}>确认删除</button>
                    {failures[deleting] && <div className="syncIssue" role="alert">{failures[deleting]}</div>}
                  </div>
                )}
              </div>
            );
          })}
        </div>
        {filteredPortEntries.length > PAGE_SIZE && (
          <div className="portInventoryPagination">
            <span>
              第 {currentPage} / {pageCount} 页，
              共 {filteredPortEntries.length} 条
            </span>
            <div>
              <button
                type="button"
                className="secondary"
                disabled={saving || currentPage <= 1}
                onClick={() => changePage(currentPage - 1)}
              >
                上一页
              </button>
              <button
                type="button"
                className="secondary"
                disabled={saving || currentPage >= pageCount}
                onClick={() => changePage(currentPage + 1)}
              >
                下一页
              </button>
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
