import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { Check, ListChecks, Plus, Radar, RefreshCw, SlidersHorizontal, Trash2 } from "lucide-react";
import { api } from "./api";
import { formatUserError } from "./errors";
import { Field } from "./Fields";
import { portInventoryEntryFormRule } from "./formRules";
import { prepareForm } from "./formValidation";
import type { LatestWrites } from "./latestWrites";
import { acknowledgePurpose, filterPorts, insertPort, isPortResult, parsePortRange, portKey, portSourceLabel } from "./portInventoryState";
import { StaleRequestError } from "./requestGeneration";
import type { AgentTaskStatus, PortInventory, PortInventoryEntry, PortInventorySetting, PortScanResult, Toast } from "./types";

type Props = {
  nodeId: number;
  available: boolean;
  writes: LatestWrites<string>;
  execute: (payload: Record<string, unknown>) => Promise<AgentTaskStatus | undefined>;
  notify: (type: Toast["type"], text: string) => void;
  runAction: (action: () => Promise<void>, key?: string) => Promise<void>;
  actionPending: (key: string) => boolean;
};

const PAGE_SIZE = 10;

export default function PortInventoryPanel({ nodeId, available, writes, execute, notify, runAction, actionPending }: Props) {
  const base = `/api/nodes/${nodeId}/port-inventory`;
  const active = useRef(false);
  const [attempt, setAttempt] = useState(0);
  const [loadError, setLoadError] = useState("");
  const [entries, setEntries] = useState<PortInventoryEntry[] | null>(null);
  const [editingId, setEditingId] = useState<number>();
  const [deleteId, setDeleteId] = useState<number>();
  const [drafts, setDrafts] = useState<Record<number, string>>({});
  const [portRangeStart, setPortRangeStart] = useState("");
  const [portRangeEnd, setPortRangeEnd] = useState("");
  const [portSearch, setPortSearch] = useState("");
  const [page, setPage] = useState(1);
  const [portScanResults, setPortScanResults] = useState<PortScanResult[] | null>(null);
  const [partial, setPartial] = useState(false);

  useEffect(() => {
    let cancelled = false;
    active.current = true;
    async function load() {
      // 关闭后立刻重开时，先等待上次离开输入框触发的保存。
      await writes.flush();
      if (cancelled) return;
      const data = await api<PortInventory>(base);
      if (cancelled) return;
      setEntries(data.entries);
      setPortRangeStart(String(data.setting.range_start ?? ""));
      setPortRangeEnd(String(data.setting.range_end ?? ""));
    }
    void load().catch((error) => {
      if (!cancelled && !(error instanceof StaleRequestError)) setLoadError(formatUserError(error));
    });
    return () => { cancelled = true; active.current = false; };
  }, [attempt, base, writes]);

  const keys = useMemo(() => new Set(entries?.map(portKey)), [entries]);
  const filteredPortEntries = useMemo(() => filterPorts(entries ?? [], portSearch, editingId), [entries, portSearch, editingId]);
  const pageCount = Math.max(1, Math.ceil(filteredPortEntries.length / PAGE_SIZE));
  const currentPage = Math.min(pageCount, page);
  const pagedPortEntries = filteredPortEntries.slice((currentPage - 1) * PAGE_SIZE, currentPage * PAGE_SIZE);
  const busy = (key: string) => actionPending(`${base}:${key}`);
  const run = (key: string, action: () => Promise<void>) => void runAction(action, `${base}:${key}`);
  const rangeBusy = busy("range") || busy("scan");

  async function scan() {
    if (!available) return;
    const task = await execute(parsePortRange(portRangeStart, portRangeEnd));
    if (task?.status !== "succeeded" || !active.current) return;
    if (!Array.isArray(task.result?.ports)) throw new Error("节点返回的端口列表无效");
    const results = task.result.ports.filter(isPortResult);
    setPartial(Boolean(task.result.truncated) || results.length !== task.result.ports.length);
    setPortScanResults(results);
    notify("success", `扫描完成，收到 ${results.length} 条占用记录。`);
  }

  async function saveRange() {
    const range = parsePortRange(portRangeStart, portRangeEnd);
    await writes.save(`${base}/range`, async () => {
      await api<PortInventorySetting>(`${base}/range`, { method: "PUT", body: JSON.stringify(range) });
    });
    if (!active.current) return;
    notify("success", "端口范围已保存。");
    if (available && window.confirm("端口范围已保存，是否立即扫描该范围内正在监听的端口？")) await scan();
  }

  function resetResults() {
    setPortScanResults(null);
    setPartial(false);
  }

  async function addEntry(entry: PortScanResult) {
    await writes.save(`${base}/new/${portKey(entry)}`, async () => {
      const created = await api<PortInventoryEntry>(`${base}/entries`, {
        method: "POST",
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

  function addManualEntry(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const element = event.currentTarget;
    const form = prepareForm(element, portInventoryEntryFormRule, notify);
    if (!form) return;
    run("create", async () => {
      const protocol = form.get("protocol") === "UDP" ? "UDP" : "TCP";
      await addEntry({ protocol, port: Number(form.get("port")), purpose: String(form.get("purpose") || "").trim() });
      element.reset();
    });
  }

  function savePurpose(entry: PortInventoryEntry, purpose: string) {
    const url = `${base}/entries/${entry.id}`;
    if (drafts[entry.id] === undefined) return;
    if (purpose === entry.purpose && !writes.has(url)) {
      setDrafts((current) => acknowledgePurpose(current, entry.id, purpose));
      return;
    }
    void runAction(() => writes.save(url, async () => {
      const updated = await api<PortInventoryEntry>(url, { method: "PATCH", body: JSON.stringify({ purpose }) });
      setEntries((current) => current?.map((item) => item.id === entry.id ? updated : item) ?? null);
      setDrafts((current) => acknowledgePurpose(current, entry.id, purpose));
    }));
  }

  function deleteEntry(id: number) {
    const url = `${base}/entries/${id}`;
    run(`delete:${id}`, () => writes.save(url, async () => {
      await api(url, { method: "DELETE" });
      if (!active.current) return;
      setDeleteId(undefined);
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
            <input disabled={rangeBusy} value={portRangeStart} onChange={(event) => { resetResults(); setPortRangeStart(event.currentTarget.value); }} placeholder="23000" inputMode="numeric" />
          </Field>
          <Field label="结束端口" requiredMark>
            <input disabled={rangeBusy} value={portRangeEnd} onChange={(event) => { resetResults(); setPortRangeEnd(event.currentTarget.value); }} placeholder="23099" inputMode="numeric" />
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
      </section>

      {partial && <p role="status">扫描结果不完整，只显示节点返回的有效记录。</p>}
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
                    disabled={exists || busy(`add:${portKey(result)}`)}
                    onClick={() => run(`add:${portKey(result)}`, () => addEntry(result))}
                  >
                    <Plus size={15} /> {exists ? "已登记" : "登记"}
                  </button>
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
          <input className="portInventorySearch" aria-label="搜索端口台账" value={portSearch} type="search" onChange={(event) => { setPortSearch(event.currentTarget.value); setPage(1); setDeleteId(undefined); }} placeholder="搜索端口、用途、来源" />
        </div>
        <form className="portInventoryEntryForm" onSubmit={addManualEntry}>
          <select name="protocol" disabled={busy("create")} defaultValue="TCP" aria-label="传输协议" title="选择该端口使用 TCP 还是 UDP">
            <option value="TCP">TCP</option>
            <option value="UDP">UDP</option>
          </select>
          <input name="port" disabled={busy("create")} placeholder="端口号" inputMode="numeric" aria-label="端口号" required />
          <input name="purpose" disabled={busy("create")} maxLength={255} placeholder="用途，例如 WireGuard" aria-label="端口用途" />
          <button type="submit" disabled={busy("create")}><Plus size={16} /> 添加条目</button>
        </form>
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
          ) : pagedPortEntries.map((entry) => (
            <div className="portInventoryRow" key={entry.id}>
              <div className="portInventoryPort">
                <span>{entry.protocol}</span>
                <strong>{entry.port}</strong>
              </div>
              <input
                aria-label={`${entry.protocol} ${entry.port} 端口用途`}
                maxLength={255}
                disabled={busy(`delete:${entry.id}`)}
                value={drafts[entry.id] ?? entry.purpose}
                onChange={(event) => {
                  const purpose = event.currentTarget.value;
                  setDrafts((current) => ({ ...current, [entry.id]: purpose }));
                }}
                onKeyDown={(event) => {
                  if (event.nativeEvent.isComposing) return;
                  if (event.key === "Escape" && drafts[entry.id] !== undefined) {
                    event.preventDefault();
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
                disabled={busy(`delete:${entry.id}`)}
                onClick={() => setDeleteId(deleteId === entry.id ? undefined : entry.id)}
              >
                <Trash2 size={16} />
              </button>
              {deleteId === entry.id && (
                <div className="portDeleteConfirm">
                  <span>删除 {entry.protocol} {entry.port} 的台账记录？</span>
                  <button type="button" className="secondary" disabled={busy(`delete:${entry.id}`)} onClick={() => setDeleteId(undefined)}>取消</button>
                  <button type="button" className="danger" disabled={busy(`delete:${entry.id}`)} onClick={() => deleteEntry(entry.id)}>确认删除</button>
                </div>
              )}
            </div>
          ))}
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
                disabled={currentPage <= 1}
                onClick={() => { setPage(currentPage - 1); setDeleteId(undefined); }}
              >
                上一页
              </button>
              <button
                type="button"
                className="secondary"
                disabled={currentPage >= pageCount}
                onClick={() => { setPage(currentPage + 1); setDeleteId(undefined); }}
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
