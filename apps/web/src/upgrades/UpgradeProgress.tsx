import { useState } from "react";
import { ArrowLeft, CircleAlert, Pause, Play, Square } from "lucide-react";
import { formatDateTime } from "../dateTime";
import { active, memberNames, progress, statusNames, type Batch, type Control, type Write } from "./model";
import styles from "./UpgradeCenter.module.css";

type Props = {
  batch: Batch;
  busy: boolean;
  write: Write;
  submit: (action: Control) => Promise<void>;
  back: () => void;
};

const hints = {
  running: "可关闭此窗口。主控会等待当前批次重启确认，再下发下一批。",
  paused: "已暂停后续下发，当前批次仍会执行。继续时跳过失败节点。",
  stopping: "未领取的任务已取消，正在等待已领取的任务结束。",
  stopped: "已停止。已完成的升级保留，未执行的节点可重新预检。",
  failed: "批次已结束。请检查失败节点，处理后可重新预检并选择。",
  completed: "全部节点已确认目标版本。",
};

function tone(status: string) {
  if (["succeeded", "completed"].includes(status)) return "success";
  if (status === "failed") return "danger";
  if (["paused", "stopping"].includes(status)) return "warning";
  return ["waiting", "stopped", "cancelled"].includes(status) ? "muted" : "active";
}

export function UpgradeProgress({ batch, busy, write, submit, back }: Props) {
  const stats = progress(batch);
  const [confirmation, setConfirmation] = useState<{ action: Control; revision: string }>();
  const confirming = confirmation?.revision === batch.revision ? confirmation.action : null;
  const stop = confirming === "stop";
  function ask(action: Control) {
    setConfirmation({ action, revision: batch.revision });
  }
  function commit(action: Control) {
    write(async () => {
      await submit(action);
      setConfirmation(undefined);
    });
  }
  return <>
    <div className={styles.progress}>
      <div className={styles.progressTitle}>
        <h3>批次 #{batch.id} <span className={styles.state} data-tone={tone(batch.status)}>{statusNames[batch.status]}</span></h3>
        <small>每批 {batch.batch_size} 台 · {formatDateTime(batch.created_at)}</small>
      </div>
      <div className={styles.meter} role="progressbar" aria-label="已结束的节点" aria-valuenow={stats.done}
        aria-valuemax={batch.count}>
        {(["succeeded", "failed", "cancelled", "working"] as const).map((key) => (
          <span key={key} data-segment={key} style={{ width: (stats[key] / batch.count) * 100 + "%" }} />
        ))}
      </div>
      <div role="status" className={styles.summary}>
        <strong>{stats.done} / {batch.count} 台已结束</strong>
        <span data-tone="success">成功 {stats.succeeded}</span><span>处理中 {stats.working}</span>
        <span>待下发 {stats.waiting}</span><span data-tone={stats.failed ? "danger" : "muted"}>失败 {stats.failed}</span>
        {stats.cancelled > 0 && <span>取消 {stats.cancelled}</span>}
      </div>
      <p>{batch.pause_reason || hints[batch.status]}</p>
    </div>
    <ol className={styles.list} aria-label="升级进度" tabIndex={0}>
      {batch.members.map((member, index) => (
        <li key={member.node_id} className={styles.progressRow}>
          <span className={styles.index}>第 {Math.floor(index / batch.batch_size) + 1} 批</span>
          <span className={styles.node}>
            <strong>{member.name}</strong>
            <small>#{member.node_id} · 原版本 v{member.current_version}</small>
          </span>
          <small>{member.task_id ? "任务 #" + member.task_id : "未创建任务"}</small>
          <span className={styles.state} data-tone={tone(member.status)}>{memberNames[member.status]}</span>
          {member.reason && <p data-tone={member.status === "failed" ? "danger" : "muted"}>{member.reason}</p>}
        </li>
      ))}
    </ol>
    {confirming && <div role="alert" className={styles.warning}>
      <CircleAlert size={17} />
      <span>{stop ? "将取消未领取的任务，已领取的任务会继续执行。停止后不能恢复该批次。"
        : `将跳过 ${stats.failed} 台失败节点，继续处理余下 ${stats.waiting} 台。`}</span>
    </div>}
    <footer className={styles.footer}>
      {confirming ? <>
        <button type="button" className="secondary" disabled={busy} onClick={() => setConfirmation(undefined)}>取消</button>
        <button type="button" className={stop ? "danger" : ""} disabled={busy} onClick={() => commit(confirming)}>
          {stop ? "确认停止" : "确认继续"}
        </button>
      </> : <>
        <button type="button" className="textButton" disabled={busy} onClick={back}><ArrowLeft size={15} />重新预检</button>
        {active(batch) && batch.status !== "stopping" && <>
          <button type="button" className="secondary" disabled={busy} onClick={() => ask("stop")}>
            <Square size={13} />停止
          </button>
          {batch.status === "running" && stats.waiting > 0 && <button type="button" disabled={busy} onClick={() => commit("pause")}>
            <Pause size={14} />暂停下发
          </button>}
          {batch.status === "paused" && stats.waiting > 0 && <button type="button" disabled={busy}
            onClick={() => stats.failed ? ask("resume") : commit("resume")}>
            <Play size={14} />继续升级
          </button>}
        </>}
      </>}
    </footer>
  </>;
}
