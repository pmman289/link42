import { useMemo, useState } from "react";
import { ArrowRight, Check, ChevronRight, Download, Info, Search, Server } from "lucide-react";
import { api } from "../api";
import {
  filter, groupNames, groupsFor, planPayload, requestId, toggleNodes, upgrades, type Batch, type Candidate,
  type Group, type Migration, type Overview, type Plan, type Summary, type Write,
} from "./model";
import { MigrationFiles } from "./MigrationFiles";
import styles from "./UpgradeCenter.module.css";

type Props = {
  overview: Overview;
  ongoing?: Summary;
  busy: boolean;
  write: Write;
  clearError: () => void;
  viewBatch: (id: number) => void;
  started: (batch: Batch) => void;
};

const groups: Group[] = ["ready", "manual", "other"];
const reasons = { current: "无需升级", offline: "离线", unavailable: "暂不支持", busy: "任务占用" };

function NodeName({ node }: { node: Candidate }) {
  return <span className={styles.node}>
    <strong>{node.name}</strong>
    <small>#{node.node_id}{node.region?.trim() ? " · " + node.region : ""}</small>
  </span>;
}

function NodeRow({ node, checked, disabled, select }: {
  node: Candidate; checked: boolean; disabled: boolean; select: (checked: boolean) => void;
}) {
  const selectable = node.mode === "ready" || node.mode === "manual";
  return (
    <div className={styles.row} data-checked={checked}>
      <label className={styles.rowMain}>
        {selectable ? <input type="checkbox" checked={checked} disabled={disabled}
          aria-label={`选择 ${node.name} #${node.node_id}`} onChange={(e) => select(e.target.checked)} />
          : <Server size={16} color="var(--muted)" />}
        <NodeName node={node} />
        <span className={styles.service}>{node.service}</span>
        <span className={styles.version}>{node.current_version ? "v" + node.current_version : "未上报"}</span>
        {node.mode === "ready" || node.mode === "manual"
          ? <span className={styles.state} data-tone={node.online ? "success" : "warning"}>{node.online ? "在线" : "离线"}</span>
          : <span className={styles.state} data-tone={node.mode === "current" ? "success" : "warning"}>{reasons[node.mode]}</span>}
      </label>
      {node.mode === "manual" && <details className={styles.reason}>
        <summary aria-label={node.name + " 的迁移原因"} title="查看迁移原因"><Info size={15} /></summary>
        <p>{node.reason}</p>
      </details>}
      {!selectable && <p className={styles.reasonText}>{node.reason}</p>}
    </div>
  );
}

export function UpgradePlan({ overview, busy, ongoing, write, clearError, viewBatch, started }: Props) {
  const categorized = useMemo(() => groupsFor(overview.nodes), [overview.nodes]);
  const [group, setGroup] = useState<Group>(categorized.ready.length ? "ready" : categorized.manual.length ? "manual" : "other");
  const [search, setSearch] = useState("");
  const [selected, setSelected] = useState(new Set<number>());
  const [size, setSize] = useState(1);
  const [plan, setPlan] = useState<Plan>();
  const [exported, setExported] = useState<Migration>();
  const manual = group === "manual";
  const selectable = manual || group === "ready";
  const locked = busy || (!!ongoing && !manual);
  const filtered = filter(categorized[group], search);
  const count = filtered.filter((row) => selected.has(row.node_id)).length;
  const sizeLimit = Math.min(overview.max_parallel, Math.max(1, selected.size));
  const atLimit = selected.size >= overview.max_nodes;
  const all = filtered.length > 0 && count === filtered.length;
  const tooMany = selected.size - count + filtered.length > overview.max_nodes;
  const target = overview.target_version;
  const back = () => { clearError(); setPlan(undefined); setExported(undefined); };
  function choose(rows: Candidate[], checked: boolean) {
    const next = toggleNodes(selected, rows, checked, overview.max_nodes);
    setSelected(next);
    setSize((previous) => Math.min(previous, Math.max(1, next.size)));
  }

  function confirm(review: Plan) {
    if (locked) return;
    write(async () => {
      const options = { method: "POST", body: JSON.stringify(planPayload(review, target)) };
      if (manual) setExported(await api<Migration>(upgrades + "/migration", options));
      else started(await api<Batch>(upgrades + "/batches", options));
    });
  }

  if (exported && plan) return <MigrationFiles data={exported} back={back} nodes={plan.selected} />;
  if (plan) return <>
    <section className={styles.review}>
      <h3 tabIndex={-1} ref={focusHeading}>{manual ? "核对迁移名单" : "确认分批升级"}</h3>
      <p>{manual
        ? "主控生成 Ansible 剧本和清单模板。下载后在管理机填写连接地址并执行，主控不会给节点下发任务。"
        : `共 ${plan.selected.length} 台，每批 ${plan.batchSize} 台。升级会重启 Agent，前一批确认新版本后再继续。失败时自动暂停。`}</p>
    </section>
    <ol className={styles.list} aria-label="已选择的节点" tabIndex={0}>
      {plan.selected.map((node, index) => <li key={node.node_id} className={styles.reviewRow}>
        <span className={styles.index}>{manual ? "#" + node.node_id : `第 ${1 + Math.floor(index / plan.batchSize)} 批`}</span>
        <strong>{node.name}{!manual && <small> · #{node.node_id}</small>}</strong><small>{node.service}</small>
        <span className={styles.version}>v{node.current_version} <ArrowRight size={13} /> v{target}</span>
      </li>)}
    </ol>
    <footer className={styles.footer}>
      <button type="button" className="secondary" disabled={busy} onClick={back}>返回选择</button>
      <button type="button" disabled={locked} onClick={() => confirm(plan)}>
        {manual ? <Download size={16} /> : <Check size={16} />}
        {busy ? "正在提交…" : manual ? "生成迁移文件" : `确认升级 ${plan.selected.length} 台`}
      </button>
    </footer>
  </>;

  return <>
    <div className={styles.tabs} role="group" aria-label="升级方式">
      {groups.map((key) => <button type="button" key={key} aria-pressed={group === key} disabled={busy}
        onClick={() => {
          if (group === key) return;
          setGroup(key); setSearch(""); setSelected(new Set()); setSize(1); clearError();
        }}>{groupNames[key]} <span>{categorized[key].length}</span></button>)}
    </div>
    <div className={styles.explanation}>
      {ongoing && !manual ? <>
        <span>批次 #{ongoing.id} 尚未结束。</span>
        <button type="button" className="textButton" onClick={() => viewBatch(ongoing.id)}>查看进度<ChevronRight size={14} /></button>
      </> : manual ? "这些节点需要在本机使用安装器。可统一导出 Ansible 剧本，在管理机逐台迁移，失败即停。"
        : group === "ready" ? "由主控逐批下发，Agent 重启并确认新版本后继续。任一台失败，后续批次暂停。"
          : "已是目标版本、离线、任务占用或缺少匹配资源的节点无法直接升级。"}
    </div>
    <div className={styles.filters}>
      {selectable && <label className={styles.selectAll}>
        <input type="checkbox" ref={(input) => { if (input) input.indeterminate = count > 0 && !all; }}
          checked={all} onChange={(e) => choose(filtered, e.target.checked)}
          disabled={locked || !filtered.length || tooMany} />
        全选{search.trim() ? "结果" : ""} · {filtered.length}
      </label>}
      <div className={`searchBox ${styles.search}`}>
        <Search size={15} />
        <input type="search" value={search} placeholder="搜索节点" title="可按名称、地域、版本或编号筛选" aria-label="筛选升级节点"
          onChange={(e) => setSearch(e.target.value)} />
      </div>
    </div>
    {selectable && tooMany && <p className={styles.explanation}>
      每次最多选择 {overview.max_nodes} 台。请缩小筛选范围或逐台勾选。
    </p>}
    <div className={styles.list} key={group + search} role="group" aria-label={groupNames[group] + "节点"}
      tabIndex={selectable && !locked ? undefined : 0}>
      {filtered.map((node) => <NodeRow key={node.node_id} node={node} checked={selected.has(node.node_id)}
        disabled={locked || (atLimit && !selected.has(node.node_id))} select={(value) => choose([node], value)} />)}
      {!filtered.length && <p className={styles.empty}>{search.trim() ? "没有匹配的节点" : "该分组暂无节点"}</p>}
    </div>
    {selectable && <footer className={styles.footer}>
      <div className={styles.selection} role="status">
        <strong>已选 {selected.size} 台</strong>
        {atLimit ? "已达上限" : selected.size > count ? `含筛选外 ${selected.size - count} 台` : ""}
        {selected.size > 0 && <button type="button" className="textButton" disabled={locked}
          onClick={() => { setSelected(new Set()); setSize(1); }}>清空</button>}
      </div>
      {!manual && <label className={styles.batchSize}>每批
        <select disabled={locked} value={Math.min(size, sizeLimit)} aria-label="每批节点数量"
          onChange={(e) => setSize(Number(e.target.value))}>
          {Array.from({ length: sizeLimit }, (_, i) => <option key={i} value={i + 1}>{i + 1} 台</option>)}
        </select>
      </label>}
      <button type="button" disabled={locked || !selected.size} onClick={() => setPlan({
        selected: categorized[group].filter((row) => selected.has(row.node_id)),
        batchSize: Math.min(size, sizeLimit), requestId: requestId(),
      })}>{manual ? "核对迁移名单" : "核对升级名单"}<ArrowRight size={15} /></button>
    </footer>}
  </>;
}

function focusHeading(heading: HTMLHeadingElement | null) {
  heading?.focus({ preventScroll: true });
}
