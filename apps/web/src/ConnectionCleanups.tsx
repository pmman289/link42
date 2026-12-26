import { useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { ArrowDownRight, ChevronDown, ChevronUp, CircleAlert, RotateCcw } from "lucide-react";
import { api } from "./api";
import { ConfirmDialog } from "./console/Modal";
import { useNotify, useOperations } from "./console/useOperations";
import type { useResource } from "./console/useResource";
import { formatDateTime } from "./dateTime";
import { formatUserError } from "./errors";
import { isNodeSelectable, statusNames } from "./networkOverview";
import { StaleRequestError } from "./requestGeneration";
import { taskStates } from "./taskActivity";
import type { NodeItem } from "./types";
import styles from "./ConnectionCleanups.module.css";

export const cleanupPath = "/api/connection-cleanups";
export type ConnectionCleanup = {
  id: number;
  revision: string;
  task_id: number;
  node_id: number;
  node_name: string;
  interface_name: string;
  previous_name: string | null;
  protocol: "wireguard" | "gre";
  status: "pending" | "running" | "failed" | "cancelled";
  updated_at: string;
};

type Decision = { item: ConnectionCleanup; action: "retry" | "dismiss" };
type Props = {
  resource: ReturnType<typeof useResource<ConnectionCleanup[]>>;
  nodes: Map<number, NodeItem>;
  showTask: (id: number) => void;
  refreshTasks: () => void;
  focusRecords: () => void;
};

const protocol = { wireguard: "WireGuard", gre: "GRE" };
const previewSize = 4;

function needsDecision(item: ConnectionCleanup) {
  return item.status === "failed" || item.status === "cancelled";
}

function CleanupConfirmation({ decision, resource, nodes, refreshTasks, close }:
  Pick<Props, "resource" | "nodes" | "refreshTasks"> & { decision: Decision; close: () => void }) {
  const { item, action } = decision;
  const dismiss = action === "dismiss";
  const [typed, setTyped] = useState("");
  const [accepted, setAccepted] = useState(false);
  const [error, setError] = useState("");
  const { busy, run, lifetime } = useOperations();
  const notify = useNotify();
  const node = nodes.get(item.node_id);
  // 只确认打开弹窗时的版本。列表刷新或其他会话的重试都不能把输入转给下一次任务。
  const current = resource.data?.find((row) => row.id === item.id);
  const changed = current?.revision !== item.revision || current.task_id !== item.task_id
    || current.node_name !== item.node_name || current.status !== item.status
    || current.interface_name !== item.interface_name || current.previous_name !== item.previous_name;
  const issue = error || (resource.error ? "无法核实最新清理状态，请关闭后刷新列表。"
    : changed ? "清理记录已更改，请关闭后重新核对。"
    : !dismiss && (!node || !isNodeSelectable(node)) ? "请等待节点上线后再重试。" : "");
  const disabled = !!issue || typed !== item.interface_name || (dismiss && !accepted);

  function confirm() {
    if (disabled) return;
    void run(action, async () => {
      const assertCurrent = lifetime.capture();
      try {
        const result = await api<{ status: "queued" | "dismissed" }>(`${cleanupPath}/${item.id}/${action}`, {
          method: "POST", body: JSON.stringify({ revision: item.revision, interface_name: typed }),
        });
        if (result.status !== (dismiss ? "dismissed" : "queued")) {
          throw new Error("主控返回的操作结果异常，请先刷新并核对清理状态。");
        }
      } catch (failure) {
        assertCurrent();
        if (failure instanceof StaleRequestError) throw failure;
        setError(formatUserError(failure));
        // 响应中断时主控可能已经派发新任务。即使暂停自动更新，也要核对两份记录。
        refreshTasks();
        void resource.refresh(true);
        return;
      }
      assertCurrent();
      if (!dismiss) refreshTasks();
      await resource.refresh(true);
      assertCurrent();
      close();
      notify("success", `${item.node_name} · ${item.interface_name} ` + (dismiss
        ? "已放弃清理，接口名已释放。请手动核对节点文件。"
        : "清理任务已重新排队，等待节点回执。"));
    });
  }

  // 放在应用根部，与其他弹窗共用背景隔离、焦点管理和 Esc 关闭逻辑。
  return createPortal(
    <ConfirmDialog title={dismiss ? "放弃清理" : "重试清理"} label={dismiss ? "确认放弃清理" : "确认重试清理"}
      subtitle={`${item.node_name} · ${protocol[item.protocol]} · 任务 #${item.task_id}`}
      disabled={disabled} busy={busy} close={close} confirm={confirm}>
      <p>清理接口 <strong><code>{item.interface_name}</code></strong>
        {item.previous_name && <>，改名关联接口 <strong><code>{item.previous_name}</code></strong></>}</p>
      <p className={styles.warning}>{dismiss
        ? "主控将释放接口名，不再重试。节点上剩余的文件会保留，服务可能仍在运行。再次使用这些名称可能覆盖现有配置。"
        : "节点将继续原删除操作，可能停止相关服务并删除配置文件。请先核对接口用途，避免中断其他连接。"}</p>
      <label className="field">
        <span className="fieldLabel">输入接口名 <code>{item.interface_name}</code> 确认</span>
        <input value={typed} disabled={busy || !!issue} autoComplete="off" autoCapitalize="none" spellCheck={false}
          onChange={(event) => setTyped(event.currentTarget.value)} />
      </label>
      {dismiss && <label className="checkField">
        <input type="checkbox" checked={accepted} disabled={busy || !!issue}
          onChange={(event) => setAccepted(event.currentTarget.checked)} />
        我了解名称冲突风险，会自行处理节点上残留的配置和服务。
      </label>}
      {!busy && issue && <p role="alert" className="syncIssue">{issue}</p>}
    </ConfirmDialog>, document.getElementById("root")!,
  );
}

export function ConnectionCleanups({ resource, nodes, showTask, refreshTasks, focusRecords }: Props) {
  const { data, loading, error, refresh } = resource;
  const [decision, setDecision] = useState<Decision | null>(null);
  const [expanded, setExpanded] = useState(false);
  const heading = useRef<HTMLHeadingElement>(null);
  const items = [...(data ?? [])].sort((a, b) => Number(needsDecision(b)) - Number(needsDecision(a)));

  const restoreFocus = useRef(false);
  function close() {
    restoreFocus.current = true;
    setDecision(null);
  }

  useLayoutEffect(() => {
    if (decision || !restoreFocus.current) return;
    restoreFocus.current = false;
    // 等弹窗真正卸载并解除背景隔离。若原按钮已消失，再将键盘焦点交给剩余列表。
    requestAnimationFrame(() => {
      const focused = document.activeElement;
      if (focused && focused !== document.body && focused !== document.documentElement) return;
      if (heading.current) heading.current.focus();
      else focusRecords();
    });
  }, [decision, focusRecords]);

  return <>
    {loading && !data && <span className="srOnly" role="status">正在读取连接清理状态…</span>}
    {(items.length > 0 || error) && (
      <section className={`dashboardCard ${styles.panel}`} aria-labelledby="cleanup-title">
        <div className="cardHeader">
          <h2 id="cleanup-title" ref={heading} tabIndex={-1}>待清理的连接
            {items.length > 0 && <span className="countLabel">{items.length}</span>}
          </h2>
          {items.length > previewSize && <button type="button" className="textButton" aria-expanded={expanded}
            onClick={() => setExpanded(!expanded)}>
            {expanded ? <>收起<ChevronUp size={15} /></> : <>查看全部<ChevronDown size={15} /></>}
          </button>}
        </div>
        {error && <div className="syncIssue" role="alert">
          <CircleAlert size={16} /><span>读取清理状态失败。{error}{data && " 当前显示上次读取的结果。"}</span>
          <button type="button" className="textButton" disabled={loading} onClick={() => void refresh(true)}>重试读取</button>
        </div>}
        {items.length > 0 && <>
          <p className={`muted ${styles.note}`}>连接已从主控移除。节点确认清理成功前，相关接口名仍被占用。</p>
          <ul className={styles.list}>
            {(expanded ? items : items.slice(0, previewSize)).map((item) => {
              const node = nodes.get(item.node_id);
              const online = !!node && isNodeSelectable(node);
              return <li key={item.revision} className={styles.row}>
                <div className={styles.node}>
                  <strong>{item.node_name}</strong>
                  <small>节点 #{item.node_id} · {statusNames[node?.status ?? "unknown"] ?? "未知"}</small>
                </div>
                <div className={styles.names}>
                  <strong><code>{item.interface_name}</code></strong>
                  <small>{protocol[item.protocol]}{item.previous_name && <> · 关联名 <code>{item.previous_name}</code></>}</small>
                </div>
                <button type="button" className={`textButton ${styles.task}`} onClick={() => showTask(item.task_id)}>
                  任务 #{item.task_id}<ArrowDownRight size={14} aria-hidden="true" />
                </button>
                <div className={styles.state}>
                  <span className="taskStatus" data-state={item.status}><i />{taskStates[item.status]}</span>
                  <small>{formatDateTime(item.updated_at)}</small>
                </div>
                <div className={styles.actions}>
                  {needsDecision(item) ? <>
                    {!online && <small>节点上线后可重试</small>}
                    <button type="button" className="secondary" disabled={!online || !!error}
                      onClick={() => setDecision({ item, action: "retry" })}>
                      <RotateCcw size={14} aria-hidden="true" />重试清理
                    </button>
                    <button type="button" className="textButton" disabled={!!error}
                      onClick={() => setDecision({ item, action: "dismiss" })}>放弃清理</button>
                  </> : <small>{item.status === "running" ? "等待节点回执" : "等待节点领取"}</small>}
                </div>
              </li>;
            })}
          </ul>
        </>}
      </section>
    )}
    {decision && <CleanupConfirmation decision={decision} resource={resource} nodes={nodes}
      refreshTasks={refreshTasks} close={close} />}
  </>;
}
