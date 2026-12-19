import { lazy, useEffect, useRef, useState, type FormEvent } from "react";
import { Activity, Check, ChevronDown, RefreshCw, SlidersHorizontal, Trash2, X } from "lucide-react";
import { api } from "./api";
import { AsyncPanel } from "./AsyncPanel";
import { formatUserError } from "./errors";
import { Field } from "./Fields";
import { linkMonitorFormRule } from "./formRules";
import { validateForm } from "./formValidation";
import { suggestedIp } from "./monitorTarget";
import { displayNumber } from "./networkOverview";
import { formatLoss } from "./topologyState";
import type { ConnectionItem, LinkMonitor, LinkMonitorSamplesResponse, LinkMonitorSummary, MonitorDialogTarget } from "./types";
import { pollWhileVisible } from "./visiblePolling";

const MonitorChart = lazy(() => import("./MonitorChart"));
const windows = { "1h": "1 小时", "6h": "6 小时", "1d": "1 天", "7d": "7 天", "30d": "30 天" };
type Result = { range: string; detail: LinkMonitorSamplesResponse | null };

type Props = {
  target: MonitorDialogTarget;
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
  const [error, setError] = useState("");
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    if (paused) return;
    let current = true;
    let loading = false;
    async function read() {
      if (loading) return;
      loading = true;
      try {
        const monitor = await api<LinkMonitor | null>(target.apiPath);
        if (!current) return;
        // 从链路列表直接进入未配置的监测时才需要补查推荐 IP。推荐失败仍允许手动输入。
        if (!monitor && hint.current === undefined) {
          const list = await api<ConnectionItem[]>(`/api/nodes/${target.nodeId}/connections`).catch(() => []);
          if (!current) return;
          const item = list.find((link) => link.endpoints.some((ep) => ep.endpoint_ref === target.key));
          hint.current = item ? suggestedIp(item, target.key) : "";
        }
        const detail = monitor
          ? await api<LinkMonitorSamplesResponse>(`/api/link-monitors/${monitor.id}/samples?window=${range}`)
          : null;
        if (current) {
          setResult({ detail, range });
          setError("");
        }
      } catch (failure) {
        if (current) setError(formatUserError(failure));
      } finally {
        loading = false;
      }
    }
    setError("");
    const stop = pollWhileVisible(read, interval, true);
    return () => { current = false; stop(); };
  }, [target, range, interval, paused, attempt]);
  return { result, setResult, hint: hint.current, error, retry: () => setAttempt((value) => value + 1) };
}

function MonitorStats({ summary }: { summary: LinkMonitorSummary }) {
  const latency = (value: number | null) => <>{displayNumber(value)}{value !== null && <small>ms</small>}</>;
  return (
    <div className="monitorStats">
      <dl><dt>当前延迟</dt><dd>{summary.last_latency_ms === null ? "无响应" : latency(summary.last_latency_ms)}</dd></dl>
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

export default function MonitorDialog({ target, refreshInterval, pending, run, changed, close }: Props) {
  const [range, setRange] = useState("1h");
  const [editing, setEditing] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const settings = useRef<HTMLDivElement>(null);
  const { result, setResult, hint, error, retry } = useMonitorData(target, range, refreshInterval, !!pending);
  const monitor = result?.detail?.monitor;
  const current = result?.range === range ? result.detail : undefined;
  const summary = current?.summary;
  const showForm = !monitor || editing;

  useEffect(() => {
    if (editing) settings.current?.scrollIntoView({ block: "nearest" });
  }, [editing, confirming]);

  function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (confirming) return;
    const form = event.currentTarget;
    run("save", async () => {
      const values = validateForm(form, linkMonitorFormRule);
      const saved = await api<LinkMonitor>(target.apiPath, {
        method: "POST",
        body: JSON.stringify({
          target_host: String(values.get("target_host")).trim(),
          interval_seconds: Number(values.get("interval_seconds")),
          retention_days: Number(values.get("retention_days")),
          enabled: values.get("enabled") === "on",
        }),
      });
      setResult({ range, detail: { monitor: saved, summary: null, samples: [] } });
      setEditing(false);
      changed("链路监测已保存。");
    });
  }

  function remove() {
    if (!monitor) return;
    run("delete", async () => {
      await api(`/api/link-monitors/${monitor.id}`, { method: "DELETE" });
      setResult({ range, detail: null });
      setConfirming(false);
      setEditing(false);
      changed("链路监测已删除。");
    });
  }

  return (
    <div className="modalBackdrop" role="presentation">
      <section className="modalPanel monitorModal" role="dialog" aria-modal="true" aria-labelledby="monitor-title">
        <header className="modalHeader">
          <div>
            <h2 id="monitor-title"><Activity size={19} /> 链路监测</h2>
            <p className="muted">{target.nodeName} / {target.subject}{monitor && <> · {monitor.target_host}</>}</p>
          </div>
          <button data-close-dialog aria-label="关闭" type="button" className="iconButton" onClick={close}><X size={18} /></button>
        </header>
        {error && <div className="syncIssue" role="alert">
          <span>{error}{result && "，当前数据可能已过期。"}</span>
          <button className="secondary" type="button" onClick={retry}><RefreshCw size={14} />重试</button>
        </div>}
        {!result && !error && <div className="empty" role="status">正在读取监测数据…</div>}
        {monitor && <>
          <div className="monitorToolbar">
            <h3>延迟趋势{current && <small>{current.samples.length.toLocaleString()} 个样本</small>}</h3>
            <div className="filterSegments" role="group" aria-label="监测时间范围">
              {Object.entries(windows).map(([value, label]) => (
                <button type="button" key={value} aria-pressed={range === value} disabled={!!pending}
                  onClick={() => setRange(value)}>{label}</button>
              ))}
            </div>
          </div>
          <div className="monitorResults" aria-busy={!current && !error}>
            {summary && summary.sample_count > 0 && <MonitorStats summary={summary} />}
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
            <button className="monitorSettingsToggle" type="button" disabled={!!pending} aria-expanded={editing} aria-controls="monitor-form"
              onClick={() => { setEditing(!editing); setConfirming(false); }}>
              <SlidersHorizontal size={16} />监测设置
              <span>{monitor.enabled ? `每 ${monitor.interval_seconds} 秒` : "已暂停"} · 保留 {monitor.retention_days} 天</span>
              <ChevronDown size={16} />
            </button>
          ) : <h3>设置监测目标</h3>}
          <form key={monitor?.id ?? "new"} id="monitor-form" onSubmit={save} hidden={!showForm}>
            <fieldset className="monitorFields" disabled={!!pending || confirming}>
              <Field label="目标 IP" hint="建议使用对端隧道 IP。">
                <input name="target_host" placeholder="10.42.0.2" defaultValue={monitor?.target_host || hint || ""} required />
              </Field>
              <Field label="检测间隔（秒）" hint="可填 1 至 300">
                <input name="interval_seconds" inputMode="numeric" defaultValue={monitor?.interval_seconds ?? 10} required />
              </Field>
              <Field label="历史保留时间">
                <select name="retention_days" defaultValue={monitor?.retention_days ?? 7}>
                  {[1, 7, 30, 90].map((days) => <option key={days} value={days}>{days} 天</option>)}
                </select>
              </Field>
            </fieldset>
            {confirming && (
              <div className="monitorActions" role="group" aria-label="确认删除监测">
                <strong>删除此监测和历史样本？</strong>
                <button type="button" className="secondary" disabled={!!pending} onClick={() => setConfirming(false)}>取消</button>
                <button type="button" className="danger" disabled={!!pending} onClick={remove}>{pending ? "删除中…" : "确认删除"}</button>
              </div>
            )}
            <div className="monitorActions" hidden={confirming}>
              <label className="checkField">
                <input name="enabled" type="checkbox" disabled={!!pending} defaultChecked={monitor?.enabled ?? true} />启用监测
              </label>
              {monitor && <button type="button" className="deleteMonitor" disabled={!!pending}
                onClick={() => setConfirming(true)}><Trash2 size={15} />删除监测</button>}
              <button type="submit" disabled={!!pending}><Check size={16} />{pending ? "保存中…" : "保存监测"}</button>
            </div>
          </form>
        </div>}
      </section>
    </div>
  );
}
