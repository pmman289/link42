import { ArrowLeftRight, CheckCircle2, Crosshair } from "lucide-react";
import { formatLatency, formatLoss } from "../topologyState";
import { Status } from "./Controls";
import { DirectView } from "./DirectView";
import { GroupsView } from "./GroupsView";
import { Matrix } from "./Matrix";
import type { Explorer, ExplorerProps } from "./useExplorer";

function Issues({ explorer }: { explorer: Explorer }) {
  const { graph, trace } = explorer;
  const down = graph.issues.filter((t) => t.tone === "critical").length;
  if (!graph.issues.length) return <div className="noIssues" role="status">
    <CheckCircle2 size={26} />当前没有波动或不可达的链路
    <span>仅统计已有监测样本且未暂停的链路。</span>
  </div>;
  return <>
    <div className="topologyBar issuesBar">
      <Status tone="critical" label={down + " 条不可达"} />
      <Status tone="warning" label={graph.issues.length - down + " 条波动"} />
      <span>按状态、丢包率、延迟排序</span>
    </div>
    <div className="topologyScroll">
      <div className="issueColumns" aria-hidden="true">
        <span>节点与接口</span><span /><span /><span>状态</span><span>延迟</span><span>丢包率</span><span />
      </div>
      {graph.issues.map((item) => {
        const { link, tone, label, latency, loss } = item;
        const a = graph.byId.get(link.local_node_id)!.name, b = graph.byId.get(link.peer_node_id)!.name;
        const title = `在全网定位 ${a} ${link.local_interface_name} 与 ${b} ${link.peer_interface_name}，${label}，${item.caption}`;
        return <button className={`issueRow ${tone}`} key={link.id} type="button" aria-description="在全网定位" title={title}
          onClick={() => trace(graph.byPair.get(item.pairId)!, link.id)}>
          <span className="issueEnd"><strong>{a}</strong><small>{link.local_interface_name}</small></span>
          <ArrowLeftRight size={14} />
          <span className="issueEnd"><strong>{b}</strong><small>{link.peer_interface_name}</small></span>
          <Status tone={tone} label={label} />
          <span className="issueDelay">{latency === null ? (tone === "critical" ? "无响应" : "暂无延迟") : formatLatency(latency)}</span>
          <span className="issueLoss">{formatLoss(loss)}</span><Crosshair size={15} />
        </button>;
      })}
    </div>
  </>;
}

export default function TopologyPanels(props: ExplorerProps) {
  const { explorer } = props;
  return <div className="topologyPanels" data-view={explorer.mode}>
    {explorer.mode === "direct" && <DirectView key={explorer.anchor.id} {...props} />}
    {explorer.mode === "groups" && <GroupsView explorer={explorer} />}
    {explorer.mode === "matrix" && <Matrix explorer={explorer} />}
    {explorer.mode === "issues" && <Issues explorer={explorer} />}
  </div>;
}
