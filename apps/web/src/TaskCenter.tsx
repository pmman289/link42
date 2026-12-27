import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ArrowUpRight, Ban, CheckCircle2, ChevronLeft, ChevronRight, CircleAlert, CircleX, ClipboardList,
  Clock3, History, LoaderCircle, Pause, Play, Search, TimerOff, X,
} from "lucide-react";
import { ConnectionCleanups, cleanupPath, type ConnectionCleanup } from "./ConnectionCleanups";
import { refreshInterval } from "./console/useNetwork";
import { useResource } from "./console/useResource";
import { formatDateTime } from "./dateTime";
import { pollWhileVisible } from "./visiblePolling";
import {
  emptyFilters, taskDuration, taskPath, taskStates, taskTitle, type TaskActivity, type TaskPage,
} from "./taskActivity";
import type { NodeItem } from "./types";

type Props = {
  nodes: NodeItem[];
  onSelectNode?: (node: NodeItem) => void;
  refreshKey?: number;
};

const stateIcons = {
  pending: Clock3, running: LoaderCircle, succeeded: CheckCircle2, late: TimerOff, failed: CircleX, cancelled: Ban,
};

function TaskRecord({ item, asOf, openNode }: { item: TaskActivity; asOf: string; openNode?: () => void }) {
  const state = taskStates[item.status] ?? item.status;
  const status = item.overdue ? "late" : item.status;
  const Icon = stateIcons[status as keyof typeof stateIcons] ?? CircleAlert;
  const source = item.queue === "query" ? "外部查询" : "主控操作";
  return (
    <details className="activityRow">
      <summary>
        <span className="taskId">#{item.id}</span>
        <span className="taskSubject"><strong>{taskTitle(item.type)}</strong><small>{source}</small></span>
        <span className="taskNode">{item.node_name || "节点 #" + item.node_id}</span>
        <span key={status} className="taskStatus" data-state={status}>
          <Icon size={14} className={status === "running" ? "spinning" : ""} />{item.overdue ? "已超时" : state}
        </span>
        <span className="taskTime">{formatDateTime(item.created_at)}</span>
        <span className="taskRuntime">{taskDuration(item, asOf)}</span>
        <ChevronRight size={15} aria-hidden="true" />
      </summary>
      <div className="taskDetails">
        <dl>
          <div><dt>任务类型</dt><dd><code>{item.type}</code></dd></div>
          <div><dt>领取时间</dt><dd>{formatDateTime(item.started_at)}</dd></div>
          <div><dt>结束时间</dt><dd>{formatDateTime(item.finished_at)}</dd></div>
          {item.deadline_at && <div><dt>{item.status === "running" ? "执行时限" : "领取时限"}</dt>
            <dd>{formatDateTime(item.deadline_at)}</dd></div>}
          {item.change_plan_id != null && <div><dt>变更计划</dt><dd>#{item.change_plan_id}</dd></div>}
        </dl>
        <div className="taskContext">
          {item.overdue && <p>已超过时限，主控记录仍为“{state}”。请核对节点状态后再操作。</p>}
          {item.status === "failed" && <p>请核对节点状态，并用任务编号在主控日志中定位失败原因。</p>}
          {openNode && <button type="button" className="textButton" onClick={openNode}>
            查看节点<ArrowUpRight size={15} /></button>}
        </div>
      </div>
    </details>
  );
}

export default function TaskCenter({ nodes, refreshKey = 0, onSelectNode }: Props) {
  const [filters, setFilters] = useState(emptyFilters);
  const [draft, setDraft] = useState("");
  const [cursors, setCursors] = useState<number[]>([]);
  const [paused, setPaused] = useState(false);
  const resource = useResource<TaskPage>(taskPath(filters, cursors[cursors.length - 1]));
  const { data, loading, error, refresh } = resource;
  const cleanups = useResource<ConnectionCleanup[]>(cleanupPath);
  const { refresh: refreshCleanups } = cleanups;
  const emptySince = !cleanups.error && !cleanups.data?.length ? cleanups.updatedAt?.getTime() : undefined;
  const byId = useMemo(() => new Map(nodes.map((node) => [node.id, node])), [nodes]);
  const initialRefresh = useRef(refreshKey);
  const top = useRef<HTMLHeadingElement>(null);
  const filtered = Object.values(filters).some(Boolean);
  const next = data?.next_before_id;
  const latest = !cursors.length;

  const refreshAll = useCallback(() => {
    void refresh(true);
    void refreshCleanups(true);
  }, [refresh, refreshCleanups]);

  useEffect(() => {
    if (paused || !latest) return;
    return pollWhileVisible(() => {
      void refresh();
      // 清理列表独立于任务筛选。没有待办时降低频率，仍可发现其他会话发起的删除。
      if (emptySince === undefined || Date.now() - emptySince >= 30000) void refreshCleanups();
    }, refreshInterval);
  }, [paused, refresh, latest, emptySince, refreshCleanups]);

  useEffect(() => {
    if (refreshKey === initialRefresh.current) return;
    initialRefresh.current = refreshKey;
    refreshAll();
  }, [refreshKey, refreshAll]);

  function changeFilter(field: keyof typeof filters, value: string) {
    setCursors([]);
    setFilters((current) => ({ ...current, [field]: value }));
  }

  function clear() {
    setFilters(emptyFilters);
    setDraft("");
    setCursors([]);
  }

  function goToPage(path: number[]) {
    setCursors(path);
    if (!path.length && !paused) void refreshCleanups(true);
    top.current?.focus({ preventScroll: true });
    top.current?.scrollIntoView({ block: "nearest" });
  }

  function showTask(id: number) {
    setFilters({ ...emptyFilters, task_id: String(id) });
    setDraft(String(id));
    setCursors([]);
    top.current?.focus({ preventScroll: true });
    top.current?.scrollIntoView({ block: "start" });
  }

  const records = (
    <section className="dashboardCard taskCenter" aria-labelledby="tasks-title">
      <div className="cardHeader">
        <h2 id="tasks-title" ref={top} tabIndex={-1}><History size={19} />执行记录</h2>
        {latest ? <button className="secondary taskLive" type="button" onClick={() => {
          setPaused(!paused);
          if (paused) refreshAll();
        }}>{paused ? <Play size={14} /> : <Pause size={14} />}{paused ? "恢复自动更新" : "暂停自动更新"}</button>
          : <button type="button" className="textButton" onClick={() => goToPage([])}>回到最新</button>}
      </div>
      <div className="taskFilters">
        <form className="searchBox" role="search" aria-label="按任务编号查询" onSubmit={(event) => {
          event.preventDefault();
          changeFilter("task_id", draft);
        }}>
          <input type="search" value={draft} placeholder="任务编号" aria-label="任务编号" inputMode="numeric"
            pattern="[1-9][0-9]{0,14}" title="请输入不超过 15 位的正整数"
            onChange={(event) => {
              const value = event.currentTarget.value.trim().replace(/^#/, "");
              setDraft(value);
              if (!value && filters.task_id) changeFilter("task_id", "");
            }} />
          <button className="toolButton" type="submit" aria-label="查找任务"><Search size={16} /></button>
        </form>
        <select aria-label="按节点筛选" value={filters.node_id} onChange={(e) => changeFilter("node_id", e.target.value)}>
          <option value="">全部节点</option>
          {filters.node_id && !byId.has(Number(filters.node_id)) && <option value={filters.node_id}>节点 #{filters.node_id}</option>}
          {nodes.map((node) => <option key={node.id} value={node.id}>{node.name}</option>)}
        </select>
        <select aria-label="按任务状态筛选" value={filters.status} onChange={(e) => changeFilter("status", e.target.value)}>
          <option value="">全部状态</option>
          {Object.entries(taskStates).map(([key, label]) => <option key={key} value={key}>{label}</option>)}
        </select>
        <select aria-label="按队列筛选" value={filters.queue} onChange={(e) => changeFilter("queue", e.target.value)}>
          <option value="">全部队列</option>
          <option value="control">主控操作</option><option value="query">外部查询</option>
        </select>
        {filtered && <button className="textButton" type="button" onClick={clear}><X size={13} />重置</button>}
      </div>
      {error && <div className="syncIssue" role="alert"><CircleAlert size={16} />
        <span>{error}{data && " 显示上次读取的记录。"}</span>
        <button className="textButton" type="button" disabled={loading} onClick={() => void refresh(true)}>重试</button>
      </div>}
      {loading && !data && <p className="loadingDashboard" role="status">正在读取任务…</p>}
      {data && (data.items.length ? <>
        <div className="activityHead" aria-hidden="true">
          <span>编号</span><span>操作</span><span>节点</span><span>状态</span><span>创建时间</span><span>执行耗时</span>
        </div>
        {data.items.map((item) => {
          const node = byId.get(item.node_id);
          return <TaskRecord key={item.id} item={item} asOf={data.as_of}
            openNode={node && onSelectNode ? () => onSelectNode(node) : undefined} />;
        })}
      </> : <div className="noResults" role="status">
        <ClipboardList size={26} />
        {filtered || !latest ? "没有匹配的任务" : "暂无任务。创建连接、扫描配置或执行节点操作后，可在这里查看进度。"}
        {filtered && <button type="button" className="textButton" onClick={clear}>清除筛选</button>}
      </div>)}
      <footer className="taskPager">
        <span role="status">第 {cursors.length + 1} 页{data && " · " + data.items.length + " 条记录"}</span>
        <button className="secondary" type="button" disabled={latest}
          onClick={() => goToPage(cursors.slice(0, -1))}><ChevronLeft size={14} />上一页</button>
        <button className="secondary" type="button" disabled={next == null || !!error}
          onClick={() => { if (next != null) goToPage([...cursors, next]); }}>下一页<ChevronRight size={14} /></button>
      </footer>
    </section>
  );

  return <>
    <ConnectionCleanups resource={cleanups} nodes={byId} showTask={showTask}
      refreshTasks={() => void refresh(true)} focusRecords={() => top.current?.focus()} />
    {records}
  </>;
}
