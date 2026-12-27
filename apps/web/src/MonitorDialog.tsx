import { lazy, useEffect, useRef, useState, type FormEvent } from "react";
import { Activity, Check, ChevronDown, RefreshCw, SlidersHorizontal, Trash2, X } from "lucide-react";
import { api, apiWithRevision, revisionHeaders } from "./api";
import { AsyncPanel } from "./AsyncPanel";
import { DialogBackdrop, useDialogClosing } from "./console/dialogPresence";
import { useNotify } from "./console/useOperations";
import { formatUserError } from "./errors";
import { Field } from "./Fields";
import { linkMonitorFormRule } from "./formRules";
import { prepareForm } from "./formValidation";
import { monitorConflict, monitorRequest, monitorSnapshot, suggestedIp, type MonitorSnapshot } from "./monitorTarget";
import { displayNumber } from "./networkOverview";
import { formatLoss, probeReading } from "./topologyState";
import type { ConnectionItem, LinkMonitor, LinkMonitorSamplesResponse, LinkMonitorSummary, MonitorDialogTarget } from "./types";
import { pollWhileVisible } from "./visiblePolling";

const MonitorChart = lazy(() => import("./MonitorChart"));
const windows = { "1h": "1 小时", "6h": "6 小时", "1d": "1 天", "7d": "7 天", "30d": "30 天" };
type Result = { range: string; source: MonitorSnapshot; detail: LinkMonitorSamplesResponse | null };

type Props = {
  target: MonitorDialogTarget;
  online: boolean;
  refreshInterval: number;
  pending: "save" | "delete" | null;
  run: (action: "save" | "delete", request: () => Promise<void>) => void;
  changed: (message: string) => void;
  close: () => void;
};

// 同一窗口内只允许一个请求在途。切换窗口保留设置草稿，旧窗口的迟到响应不能覆盖新数据。
function useMonitorData(target: MonitorDialogTarget, range: string, interval: number, paused: boolean) {
  const [result, setResult] = useState<Result>();
  const hint = useRef(target.suggestedIp);
  const requiresVersion = useRef(false);
  const [error, setError] = useState("");
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    if (paused) return;
    const controller = new AbortController();
    const { signal } = controller;
    let loading = false;
    async function read() {
      if (loading) return;
      loading = true;
      try {
        const { data: monitor, revision } = await apiWithRevision<LinkMonitor | null>(target.apiPath, { signal });
        if (signal.aborted) return;
        if (revision) requiresVersion.current = true;
        else if (requiresVersion.current) throw new Error("缺少监测版本，无法安全更新，请重试。");
        const source = monitorSnapshot(target, monitor, revision);
        // 从链路列表直接进入未配置的监测时才需要补查推荐 IP。推荐失败仍允许手动输入。
        if (!monitor && hint.current === undefined) {
          const list = await api<ConnectionItem[]>(`/api/nodes/${target.nodeId}/connections`, { signal }).catch(() => []);
          if (signal.aborted) return;
          const item = list.find((link) => link.endpoints.some((ep) =>
            ep.node_id === target.nodeId && ep.endpoint_ref === target.key));
          hint.current = item ? suggestedIp(item, target.key, target.serviceManager) : "";
        }
        let detail = null;
        if (monitor) {
          const samples = await apiWithRevision<LinkMonitorSamplesResponse>(
            `/api/link-monitors/${monitor.id}/samples?window=${range}`, { signal, headers: revisionHeaders(revision) },
          );
          const snapshot = monitorSnapshot(target, samples.data.monitor, samples.revision, samples.data.summary);
          if (snapshot.version !== source.version) throw new Error("监测设置在读取样本时发生变化，请重试。");
          detail = samples.data;
        }
        if (!signal.aborted) {
          setResult({ source, detail, range });
          setError("");
        }
      } catch (failure) {
        if (!signal.aborted) setError(formatUserError(failure));
      } finally {
        loading = false;
      }
    }
    const stop = pollWhileVisible(read, interval, true);
    return () => { controller.abort(); stop(); };
  }, [target, range, interval, paused, attempt]);
  return { result, clear: () => setResult(undefined), hint: hint.current, error, retry: () => setAttempt((value) => value + 1) };
}

function MonitorStats({ summary }: { summary: LinkMonitorSummary }) {
  const latency = (value: number | null) => <>{displayNumber(value)}{value !== null && <small>ms</small>}</>;
  return (
    <div className="monitorStats">
      <dl><dt>最近探测</dt><dd>{summary.last_latency_ms === null ? probeReading(summary) : latency(summary.last_latency_ms)}</dd></dl>
      <dl><dt>平均延迟</dt><dd>{latency(summary.avg_latency_ms)}</dd></dl>
      <dl><dt>峰值延迟</dt><dd>{latency(summary.max_latency_ms)}</dd></dl>
      <dl><dt>抖动</dt><dd>{latency(summary.jitter_ms)}</dd></dl>
      <dl>
        <dt>丢包率{summary.packet_loss > 0 && <i className="lossMark" title="图表底部的红线表示无响应的样本" />}</dt>
        <dd>{formatLoss(summary.packet_loss)}</dd>
      </dl>
      <dl><dt>稳定度</dt><dd>{summary.stability_score}<small>/ 100</small></dd></dl>
    </div>
  );
}

export default function MonitorDialog({ target, online, refreshInterval, pending, run, changed, close }: Props) {
  const notify = useNotify();
  const [formKey, setFormKey] = useState(0);
  const [range, setRange] = useState("1h");
  const [editing, setEditing] = useState(false);
  const [initial, setInitial] = useState<MonitorSnapshot>();
  const [invalidated, setInvalidated] = useState(false);
  const [confirmation, setConfirmation] = useState<MonitorSnapshot>();
  const settings = useRef<HTMLDivElement>(null);
  const closing = useDialogClosing();
  const { result, clear, hint, error, retry } = useMonitorData(target, range, refreshInterval, closing || !!pending);
  const source = result?.source;
  const monitor = source?.monitor;
  const draft = initial ? initial.monitor : monitor;
  const expired = invalidated || (!!initial && initial.instance !== source?.instance);
  const updated = expired || (!!initial && initial.version !== source?.version);
  const confirming = !!confirmation && !error && confirmation.version === source?.version;
  const blocked = !!pending || !!error || expired;
  const current = result?.range === range ? result.detail : undefined;
  const summary = current?.summary;
  const showForm = !monitor || editing || expired;

  useEffect(() => {
    // 新建表单默认展开，也要记住空配置所属的端点实例。
    if (source && !source.monitor && !initial) setInitial(source);
    // 一度失效的草稿必须显式重载。空配置可能在另一人创建并删除监测后再次出现。
    if (expired) setInvalidated(true);
    if (confirmation && !confirming) setConfirmation(undefined);
  }, [source, initial, expired, confirmation, confirming]);

  useEffect(() => {
    if (editing) settings.current?.scrollIntoView({ block: "nearest" });
  }, [editing, confirming]);

  function resetForm(next?: MonitorSnapshot) {
    setInitial(next);
    setInvalidated(false);
    setEditing(!!next?.monitor);
    setConfirmation(undefined);
    setFormKey((value) => value + 1);
  }

  function finish(message: string) {
    clear();
    resetForm();
    retry();
    changed(message);
  }

  function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!source || !showForm || confirming || !online || blocked) return;
    const values = prepareForm(event.currentTarget, linkMonitorFormRule, notify);
    if (!values) return;
    const request = monitorRequest(target.apiPath, values, draft ?? undefined);
    if (draft && monitor && monitorConflict(draft, monitor, request.settings)) {
      notify("error", "你修改的字段已被其他人更新。请先载入当前设置，再核对并修改。");
      return;
    }
    run("save", async () => {
      await api(request.path, {
        method: request.method, body: JSON.stringify(request.settings), headers: revisionHeaders(source.revision),
      });
      finish("链路监测已保存。");
    });
  }

  function remove() {
    if (!confirming || !confirmation.monitor || blocked) return;
    const { monitor, revision } = confirmation;
    run("delete", async () => {
      try {
        await api(`/api/link-monitors/${monitor.id}`, { method: "DELETE", headers: revisionHeaders(revision) });
      } finally {
        setConfirmation(undefined);
      }
      finish("链路监测已删除。");
    });
  }

  return (
    <DialogBackdrop>
      <section className="modalPanel monitorModal" role="dialog" aria-modal="true" aria-labelledby="monitor-title">
        <header className="modalHeader">
          <div>
            <h2 id="monitor-title"><Activity size={19} /> 链路监测</h2>
            <p className="muted">{target.nodeName} / {target.subject}{monitor && <> · {monitor.name} · {monitor.target_host}</>}</p>
          </div>
          <button data-close-dialog aria-label="关闭" disabled={!!pending} type="button" className="iconButton" onClick={close}><X size={18} /></button>
        </header>
        {error && <div className="syncIssue" role="alert">
          <span>{error}{result && "，当前数据可能已过期。"}</span>
          <button className="secondary" type="button" onClick={retry}><RefreshCw size={14} />重试</button>
        </div>}
        {!result && !error && <div className="empty" role="status">正在读取监测数据…</div>}
        {monitor && <>
          <div className="monitorToolbar">
            <h3>{monitor.enabled ? "延迟趋势" : "已暂停 · 历史延迟"}{current && <small>{current.samples.length >= 20000 ? "最近 " : ""}{current.samples.length.toLocaleString()} 个样本</small>}</h3>
            <div className="filterSegments" role="group" aria-label="监测时间范围">
              {Object.entries(windows).map(([value, label]) => (
                <button type="button" key={value} aria-pressed={range === value} disabled={!!pending}
                  onClick={() => setRange(value)}>{label}</button>
              ))}
            </div>
          </div>
          <div className="monitorResults" aria-busy={!current && !error}>
            {summary && summary.sample_count > 0 && <MonitorStats summary={{
              ...summary, last_success: summary.last_success ?? current?.samples[current.samples.length - 1]?.success,
            }} />}
            {!!current?.samples.length ? (
              <AsyncPanel name="延迟图表">
                <MonitorChart samples={current.samples} interval={monitor.interval_seconds} />
              </AsyncPanel>
            ) : <div className="empty" role="status">{!current
              ? (error ? "此时间范围的数据暂时不可用。" : "正在读取样本…")
              : monitor.enabled ? "所选时间范围内暂无样本，请等待节点上报或切换时间范围。" : "监测已暂停，所选时间范围内暂无样本。"}</div>}
          </div>
        </>}
        {result && <div className="monitorSettings" ref={settings}>
          {monitor ? (
            <button className="monitorSettingsToggle" type="button" disabled={!!pending || expired} aria-expanded={showForm} aria-controls="monitor-form"
              onClick={() => {
                if (!editing && !initial) setInitial(source);
                setEditing(!editing);
                setConfirmation(undefined);
              }}>
              <SlidersHorizontal size={16} />监测设置
              <span>{monitor.enabled ? `每 ${monitor.interval_seconds} 秒` : "已暂停"} · 保留 {monitor.retention_days} 天</span>
              <ChevronDown size={16} />
            </button>
          ) : <h3>设置监测目标</h3>}
          {!online && <p className="formNotice">节点已离线，恢复在线后才能保存监测设置。</p>}
          {updated && showForm && <div className="syncIssue" role="alert">
            <span>{expired ? "监测目标已删除或更换。以下是原草稿，无法保存到当前目标。"
              : "监测设置已更新。保留原草稿，只提交未冲突的修改。"}</span>
            <button type="button" className="secondary" disabled={!!pending || !!error} onClick={() => resetForm(source)}>
              载入当前设置
            </button>
          </div>}
          <form key={`${formKey}:${(initial ?? result.source).instance}`} id="monitor-form" onSubmit={save} hidden={!showForm}>
            <fieldset className="monitorFields" disabled={!online || blocked || confirming}>
              <Field label="监测名称" wide hint={draft ? "留空保留原名称。" : "留空时使用接口名称生成。"}>
                <input name="name" maxLength={80} defaultValue={draft?.name ?? ""} />
              </Field>
              <Field label="目标 IP" hint="优先探测对端链路本地地址，% 后是本端接口名。">
                <input name="target_host" placeholder="10.42.0.2" defaultValue={draft?.target_host || hint || ""} required />
              </Field>
              <Field label="检测间隔（秒）" hint="可填 1 至 300">
                <input name="interval_seconds" inputMode="numeric" defaultValue={draft?.interval_seconds ?? 10} required />
              </Field>
              <Field label="历史保留时间（天）" hint="可填 1 至 90">
                <input name="retention_days" inputMode="numeric" defaultValue={draft?.retention_days ?? 7} required />
              </Field>
            </fieldset>
            {confirming && (
              <div className="monitorActions" role="group" aria-label="确认删除监测">
                <strong>删除“{confirmation.monitor?.name}”及全部历史样本？删除后无法恢复。</strong>
                <button type="button" className="secondary" disabled={!!pending} onClick={() => setConfirmation(undefined)}>取消</button>
                <button type="button" className="danger" disabled={blocked} onClick={remove}>{pending ? "删除中…" : "确认删除"}</button>
              </div>
            )}
            <div className="monitorActions" hidden={confirming}>
              <label className="checkField">
                <input name="enabled" type="checkbox" disabled={!online || blocked} defaultChecked={draft?.enabled ?? true} />启用监测
              </label>
              {monitor && <button type="button" className="deleteMonitor" disabled={blocked || updated}
                onClick={() => setConfirmation(source)}><Trash2 size={15} />删除监测</button>}
              <button type="submit" disabled={!online || blocked}><Check size={16} />{pending === "save" ? "保存中…" : "保存监测"}</button>
            </div>
          </form>
        </div>}
      </section>
    </DialogBackdrop>
  );
}
