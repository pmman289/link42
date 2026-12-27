import { useEffect, useState } from "react";
import { History, RefreshCw } from "lucide-react";
import { api } from "../api";
import { useNetwork } from "../console/useNetwork";
import { useResource } from "../console/useResource";
import { formatUserError } from "../errors";
import { StaleRequestError } from "../requestGeneration";
import { pollWhileVisible } from "../visiblePolling";
import { active, statusNames, upgrades, type Batch, type Overview, type Summary } from "./model";
import { UpgradePlan } from "./UpgradePlan";
import { UpgradeProgress } from "./UpgradeProgress";
import styles from "./UpgradeCenter.module.css";

type Props = {
  busy: boolean;
  submit: (work: () => Promise<void>) => Promise<void>;
};

export default function UpgradeCenter({ busy, submit }: Props) {
  const { directory } = useNetwork();
  const plan = useResource<Overview>(upgrades + "/plan");
  const [view, setView] = useState<number | "plan" | null>(null);
  const [issue, setIssue] = useState("");
  const [refreshing, setRefreshing] = useState(false);
  const ongoing = plan.data?.recent.find(active);
  const current = view ?? ongoing?.id ?? "plan";
  const detail = useResource<Batch>(current === "plan" ? null : upgrades + "/batches/" + current);
  const { data: batch, refresh } = detail;
  const polling = !!batch && active(batch);
  useEffect(() => polling ? pollWhileVisible(() => void refresh(), 3000) : undefined, [polling, refresh]);

  function write(action: () => Promise<void>) {
    setIssue("");
    void submit(async () => {
      try {
        await action();
      } catch (failure) {
        if (failure instanceof StaleRequestError) throw failure;
        setIssue(formatUserError(failure));
      }
    });
  }

  function openBatch(result: Batch) {
    const { members: _members, revision: _revision, pause_reason: _reason, ...summary } = result;
    plan.patch((previous) => ({
      ...previous, recent: [summary, ...previous.recent.filter((b) => b.id !== result.id)].slice(0, 12),
    }));
    setView(result.id);
    void directory.refresh(true);
  }

  async function preflight() {
    setIssue("");
    setRefreshing(true);
    await plan.refresh(true);
    setView("plan");
    setRefreshing(false);
    void directory.refresh(true);
  }

  const history = plan.data?.recent ?? [];
  const problem = issue || (current === "plan" ? plan.error || plan.data?.issue : detail.error);
  const target = (current === "plan" ? plan.data : batch)?.target_version;
  const blocked = busy || refreshing;
  function choice(item: Summary) {
    const row = item.id === batch?.id ? batch : item;
    return <option key={row.id} value={row.id}>#{row.id} · {statusNames[row.status]} · {row.count} 台 · v{row.target_version}</option>;
  }

  return (
    <div className={styles.center}>
      <div className={styles.toolbar}>
        <div className={styles.target}>
          <span>目标版本</span>
          <strong>{target ? "v" + target : "—"}</strong>
        </div>
        {history.length > 0 && <div className={styles.history}>
          <History size={15} aria-hidden="true" />
          <select disabled={blocked} value={current} aria-label="升级预检与最近批次"
            onChange={(e) => {
              setIssue("");
              if (e.target.value === "plan") void preflight();
              else setView(Number(e.target.value));
            }}>
            <option value="plan">升级预检</option>
            {history.map(choice)}
          </select>
        </div>}
        <button type="button" className="textButton" disabled={blocked}
          onClick={() => {
            if (current === "plan") void preflight();
            else { setIssue(""); void refresh(true); }
          }}><RefreshCw size={14} />{current === "plan" ? "刷新预检" : "刷新进度"}</button>
      </div>
      {problem && <div className={styles.error} role="alert">{problem}</div>}
      {current === "plan" ? (
        plan.data && !plan.data.issue ? <UpgradePlan key={plan.updatedAt?.getTime()} overview={plan.data} busy={blocked || !!plan.error}
          ongoing={ongoing} viewBatch={setView} write={write} clearError={() => setIssue("")} started={openBatch} />
          : !problem && <p className={styles.empty} role="status">正在核对版本和节点环境…</p>
      ) : batch ? (
        <UpgradeProgress key={batch.id} batch={batch} back={() => void preflight()} busy={blocked || !!detail.error}
          write={write} submit={async (action) => {
            const result = await api<Batch>(upgrades + "/batches/" + batch.id + "/control", {
              method: "POST", body: JSON.stringify({ action, revision: batch.revision }),
            });
            detail.accept(result);
            void directory.refresh(true);
          }} />
      ) : !problem && <p className={styles.empty} role="status">正在读取批次进度…</p>}
    </div>
  );
}
