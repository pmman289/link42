import { useEffect, useMemo, useState, type ReactNode } from "react";
import {
  Activity, ArrowLeftRight, ArrowRight, ChevronRight, ChartNoAxesColumn, Expand, Info,
  Link2, Plus, RotateCcw, Search, Server, Settings2, TriangleAlert, Unplug, Waypoints, X,
} from "lucide-react";
import {
  displayNumber, filterLinks, isNodeSelectable, linkEndpoints, linkQuality, needsAttention,
  nodeMap, type Direction, type LinkFilter,
} from "./networkOverview";
import { formatLatency, formatLoss, liveReading, probeReading, summarizeMonitors } from "./topologyState";
import { formatDateTime } from "./dateTime";
import type { NodeItem, TopologyEdge, TopologyNode, TopologyResponse } from "./types";

type LinkActions = {
  configure: (edge: TopologyEdge) => void;
  monitor: (edge: TopologyEdge, side: Direction) => void;
};

type Props = LinkActions & {
  nodes: NodeItem[];
  topology: TopologyResponse;
  showMonitoring: boolean;
  canvas: ReactNode;
  canResetLayout: boolean;
  onFullscreen: () => void;
  onReset: () => void;
  onMonitorView: () => void;
  onAdd: () => void;
  onNodes: () => void;
  onSelectNode?: (node: NodeItem) => void;
};

export function ProtocolTag({ protocol }: { protocol: string }) {
  return <span className={`protocolTag ${protocol === "gre" ? "gre" : ""}`}>
    {protocol === "wireguard" ? "WireGuard" : protocol === "gre" ? "GRE" : protocol}
  </span>;
}

function NetworkStats({ nodes, edges, showAlerts }: {
  nodes: NodeItem[];
  edges: TopologyEdge[];
  showAlerts?: () => void;
}) {
  const online = nodes.filter(isNodeSelectable).length;
  const { latency, loss } = summarizeMonitors(edges.flatMap((edge) => [edge.local_monitor, edge.peer_monitor]));
  const alerts = edges.filter(needsAttention).length;
  const attention = <><TriangleAlert aria-hidden="true" size={12} />{alerts}<span>条需关注</span></>;
  return (
    <section className="networkStats" aria-label="全网统计">
      <div>
        <dl><dt><Server size={15} />在线节点</dt><dd>{online}<small className="statTotal">/ {nodes.length}</small></dd></dl>
      </div>
      <div>
        <dl><dt><Link2 size={15} />受管链路</dt><dd>{edges.length}
          {alerts > 0 && (showAlerts
            ? <button type="button" className="statAlert" aria-label={`查看 ${alerts} 条需关注的链路`} onClick={showAlerts}>{attention}</button>
            : <small className="statAlert" title={`${alerts} 条链路需关注`}>{attention}</small>)}
        </dd></dl>
      </div>
      <div title="按启用方向最近一次探测的延迟取平均，跳过未返回延迟的方向">
        <dl><dt><Activity size={15} />平均延迟</dt><dd>{displayNumber(latency)}{latency !== null && <small>ms</small>}</dd></dl>
      </div>
      <div title="按各启用方向的样本数计算全网丢包比例">
        <dl><dt><ChartNoAxesColumn size={15} />平均丢包率</dt><dd>{loss === null ? "—" : <>{formatLoss(loss).slice(0, -1)}<small>%</small></>}</dd></dl>
      </div>
    </section>
  );
}

export function TopologyLegend() {
  return (
    <div className="mapLegend" aria-label="监测状态图例">
      <span><i className="healthy" />正常</span><span><i className="warning" />波动</span>
      <span><i className="critical" />不可达</span><span><i className="unknown" />暂无数据</span>
    </div>
  );
}

function EmptyLinks({ nodes, onNodes, onAdd, onSelectNode }: Pick<Props, "nodes" | "onNodes" | "onAdd" | "onSelectNode">) {
  const online = nodes.filter(isNodeSelectable);
  const ready = online.length;
  const [source, setSource] = useState("");
  const selected = online.find((node) => String(node.id) === source) ?? online[0];
  return (
    <div className="emptyLinks">
      <Unplug size={23} />
      <div>
        <strong>尚无受管链路</strong>
        <p>{ready > 1 ? "选择一个在线节点，创建到另一节点的受管连接。" :
          nodes.length > 1 ? "至少两个节点在线后，即可创建受管连接。" : "添加第二个节点后，即可建立受管连接。"}</p>
      </div>
      {ready > 1 && onSelectNode ? <div className="quickNode">
        <select aria-label="选择起始节点" value={selected.id} onChange={(event) => setSource(event.currentTarget.value)}>
          {online.map((node) => <option key={node.id} value={node.id}>{node.name}</option>)}
        </select>
        <button type="button" className="secondary" onClick={() => onSelectNode(selected)}>进入节点<ArrowRight size={14} /></button>
      </div> : <button type="button" className="textButton" onClick={nodes.length < 2 ? onAdd : onNodes}>
        {nodes.length < 2 ? "添加节点" : "查看节点"}<ArrowRight size={14} />
      </button>}
    </div>
  );
}

type End = ReturnType<typeof linkEndpoints>[number];

function EndpointName({ point }: { point: End }) {
  return (
    <span className="endpointName">
      <strong title={point.name}>{point.name}</strong>
      <small title={point.interfaceName}>{point.interfaceName}</small>
    </span>
  );
}

function Pair({ points }: { points: readonly [End, End] }) {
  return (
    <span className="linkPair">
      <EndpointName point={points[0]} />
      <ArrowLeftRight size={15} />
      <EndpointName point={points[1]} />
    </span>
  );
}

function DirectionReading({ point, to, onClick }: { point: End; to: End; onClick: () => void }) {
  const summary = point.monitor;
  const data = liveReading(summary);
  const label = `${point.name} 到 ${to.name} 的监测`;
  const route = `${point.interfaceName} → ${to.interfaceName}`;
  return (
    <button className="directionReading" type="button" onClick={onClick}
      aria-description={route}
      title={data?.last_checked_at ? `${label} · ${formatDateTime(data.last_checked_at)}` : label}>
      <span className="readingFrom">
        <span>{point.name}</span><span className="srOnly"> 到 </span><ArrowRight size={13} />
        <span>{to.name}</span><span className="srOnly"> 的监测</span>
      </span>
      {data ? <>
        <span className="readingNumber"><span className="srOnly">延迟</span>{probeReading(data)}</span>
        <span className="readingNumber"><span className="srOnly">丢包</span>{formatLoss(data.packet_loss)}</span>
        <span className="readingNumber stability"><span className="srOnly">稳定度</span>{data.stability_score}</span>
      </> : <span className="startMonitoring">{summary?.enabled === false ? "已暂停"
        : summary ? "等待采样" : <><Plus size={14} />配置监测</>}</span>}
      <ChevronRight size={15} />
    </button>
  );
}

type LinkListProps = LinkActions & {
  edges: TopologyEdge[];
  nodes: Map<number, TopologyNode>;
  detailed?: boolean;
};

function LinkList({ edges, nodes, detailed, configure, monitor }: LinkListProps) {
  return (
    <div className={`linksList${detailed ? " detailed" : ""}`}>
      <div className="linkHead">
        <span>链路两端</span><span>协议</span><span>监测状态</span>
        {detailed ? (
          <span className="readingsHead"><span>探测方向</span><span>延迟</span><span>丢包率</span><span className="stability">稳定度</span></span>
        ) : <><span>延迟</span><span>丢包率</span></>}
      </div>
      {edges.map((edge) => {
        const points = linkEndpoints(edge, nodes);
        const { tone, label } = linkQuality(edge);
        const metrics = summarizeMonitors(points.map((p) => p.monitor));
        return (
          <div key={edge.id} className="linkRow">
            <button type="button" className="linkConfigure" title="查看连接配置" onClick={() => configure(edge)}>
              <Pair points={points} />
              <ProtocolTag protocol={edge.protocol_type} />
              <span className={`qualityTag ${tone}`}><i />{label}</span>
              {detailed ? <Settings2 size={16} /> : <>
                <span className="linkMetric"><span>延迟</span>{formatLatency(metrics.latency)}</span>
                <span className="linkMetric"><span>丢包</span>{formatLoss(metrics.loss)}</span>
                <ChevronRight size={16} />
              </>}
            </button>
            {detailed && <div className="directionReadings">
              <DirectionReading point={points[0]} to={points[1]} onClick={() => monitor(edge, "local")} />
              <DirectionReading point={points[1]} to={points[0]} onClick={() => monitor(edge, "peer")} />
            </div>}
          </div>
        );
      })}
    </div>
  );
}

export function LinkPicker({ nodes, edges, configure, close }: Omit<LinkListProps, "monitor" | "detailed"> & { close: () => void }) {
  return (
    <div className="modalBackdrop" role="presentation">
      <section className="modalPanel linkPicker" role="dialog" aria-modal="true" aria-labelledby="link-picker-title">
        <header className="modalHeader">
          <div>
            <h2 id="link-picker-title"><Link2 size={19} />选择链路</h2>
            <p className="muted">这两个节点之间有 {edges.length} 条链路，请按接口选择。</p>
          </div>
          <button data-close-dialog aria-label="关闭" type="button" className="iconButton" onClick={close}><X size={18} /></button>
        </header>
        <div className="pickerOptions">
          {edges.map((edge) => (
            <button type="button" key={edge.id} onClick={() => configure(edge)}>
              <Pair points={linkEndpoints(edge, nodes)} /><ProtocolTag protocol={edge.protocol_type} /><ChevronRight size={16} />
            </button>
          ))}
        </div>
      </section>
    </div>
  );
}

function MonitoringList({ edges, nodes, configure, monitor, filter, setFilter }: LinkListProps & {
  filter: LinkFilter;
  setFilter: (filter: LinkFilter) => void;
}) {
  const [search, setSearch] = useState("");
  const [protocol, setProtocol] = useState("all");
  const filtered = useMemo(() => filterLinks(edges, nodes, search, filter, protocol), [edges, nodes, search, filter, protocol]);
  return (
    <>
      <section className="dashboardCard monitoringList">
        <div className="cardHeader">
          <h2><Activity size={18} />链路监测<span className="countLabel">{filtered.length}</span></h2>
          <div className="linkFilters">
            <label className="searchBox">
              <Search size={15} />
              <input type="search" value={search} placeholder="节点、接口或目标 IP" aria-label="搜索链路" onChange={(event) => setSearch(event.target.value)} />
            </label>
            <select aria-label="按协议筛选" value={protocol} onChange={(event) => setProtocol(event.target.value)}>
              <option value="all">全部协议</option><option value="wireguard">WireGuard</option><option value="gre">GRE</option>
            </select>
            <select aria-label="按监测状态筛选" value={filter} onChange={(event) => setFilter(event.target.value as LinkFilter)}>
              <option value="all">全部状态</option><option value="attention">需要关注</option><option value="unmonitored">待配置监测</option>
            </select>
          </div>
        </div>
        {filtered.length ? <LinkList edges={filtered} nodes={nodes} detailed configure={configure} monitor={monitor} /> :
          <div className="noResults">没有匹配的链路<button type="button" className="textButton"
            onClick={() => { setSearch(""); setProtocol("all"); setFilter("all"); }}>清除筛选</button></div>}
      </section>
      <p className="workspaceHint"><Info size={14} />选择探测方向可查看曲线或调整监测设置。手动创建的单端连接，请在对应节点内查看。</p>
    </>
  );
}

export function NetworkOverview({
  topology, nodes, canvas, showMonitoring, canResetLayout, onReset, onFullscreen,
  onMonitorView, onNodes, onAdd, onSelectNode, configure, monitor,
}: Props) {
  const [filter, setFilter] = useState<LinkFilter>("all");
  useEffect(() => { if (!showMonitoring) setFilter("all"); }, [showMonitoring]);
  const map = useMemo(() => nodeMap(topology.nodes), [topology.nodes]);
  const { edges } = topology;
  const preview = useMemo(() => {
    const attention = edges.filter(needsAttention);
    return [...attention, ...edges.filter((edge) => !needsAttention(edge))].slice(0, 6);
  }, [edges]);

  if (!nodes.length) return (
    <section className="dashboardCard welcomePanel">
      <div className="setupIntro">
        <h2>接入第一个节点</h2>
        <p>将 Linux 主机接入主控，集中管理链路。</p>
        <button type="button" onClick={onAdd}><Plus size={16} />添加节点</button>
      </div>
      <ol className="setupSteps">
        <li><strong>登记主机</strong><p>填写节点名称、主控地址和入口地址。</p></li>
        <li><strong>安装 Agent</strong><p>在对应主机执行安装命令，按提示输入一次性令牌。</p></li>
        <li><strong>连接与监测</strong><p>导入已有配置，或接入第二个节点，创建 WireGuard 或 GRE 链路。</p></li>
      </ol>
    </section>
  );

  return (
    <>
      <NetworkStats nodes={nodes} edges={edges} showAlerts={showMonitoring ? undefined : () => {
        setFilter("attention");
        onMonitorView();
      }} />
      {!showMonitoring && (
        <section className="dashboardCard topologyPanel">
          <div className="cardHeader">
            <h2><Waypoints size={19} />网络拓扑</h2>
            <TopologyLegend />
            <div className="topologyToolbar">
              <button type="button" className="toolButton" disabled={!canResetLayout} onClick={onReset}
                aria-label="还原拓扑" title={canResetLayout ? "还原自动布局" : "当前为自动布局"}><RotateCcw size={16} /></button>
              <button type="button" className="toolButton" onClick={onFullscreen} title="全屏" aria-label="全屏"><Expand size={16} /></button>
            </div>
          </div>
          {canvas}
        </section>
      )}
      {showMonitoring && edges.length > 0
        ? <MonitoringList edges={edges} nodes={map} filter={filter} setFilter={setFilter} configure={configure} monitor={monitor} />
        : (
          <section className="dashboardCard linkPreview">
            <div className="cardHeader">
              <h2><Link2 size={18} />受管链路<span className="countLabel">{edges.length}</span></h2>
              {edges.length > 0 && <button className="textButton" type="button" onClick={onMonitorView}>查看监测<ArrowRight size={15} /></button>}
            </div>
            {edges.length > 0 ? <LinkList nodes={map} edges={preview} configure={configure} monitor={monitor} /> :
              <EmptyLinks nodes={nodes} onNodes={onNodes} onAdd={onAdd} onSelectNode={onSelectNode} />}
          </section>
        )}
    </>
  );
}
