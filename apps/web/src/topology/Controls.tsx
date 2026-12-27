import { ArrowLeftRight, ChevronRight, Focus, X } from "lucide-react";
import { TopologyLegend } from "../NetworkOverview";
import { endpoint, pairCaption, toneText, type Graph } from "./graph";
import type { ExplorerProps } from "./useExplorer";
import type { TopologyTone } from "../topologyState";

export function NodePicker({ graph, value, pick, title }: {
  graph: Graph; value?: number; pick: (id: number) => void; title: string;
}) {
  return <select aria-label={title} className="topologyPicker" value={value ?? ""}
    onChange={(event) => { if (event.currentTarget.value) pick(Number(event.currentTarget.value)); }}>
    {value === undefined && <option value="">{title}</option>}
    {graph.nodes.map((node) => <option value={node.id} key={node.id}>
      {node.name} · {graph.adjacent.get(node.id)!.size} 个直连
    </option>)}
  </select>;
}

export function Status({ tone, label = toneText[tone] }: { tone: TopologyTone; label?: string }) {
  return <span className={`routeStatus ${tone}`}><i aria-hidden="true" />{label}</span>;
}

export function MapBar({ explorer, openTopologyNode, openTopologyEdge, canFit }: ExplorerProps & { canFit: boolean }) {
  const { graph, selectedNode: node, selectedPair: pair, selectedTunnel: item, direct, show } = explorer;
  const pinned = graph.nodes.filter((n) => n.topology_x != null || n.topology_y != null).length;
  const cancel = <button className="toolButton clearFocus" aria-label="取消锁定" title="取消锁定 (Esc)" type="button"
    onClick={() => show("all")}><X size={17} /></button>;
  if (node) {
    const peers = graph.adjacent.get(node.id)!;
    const links = Array.from(peers.values()).reduce((n, p) => n + p.link_count, 0);
    return <div className="topologyBar selectedBar">
      <div className="selectionSummary" role="status">
        <strong title={node.name}>{node.name}</strong>
        <span>{peers.size} 个对端 · {links} 条链路</span>
        <span className="selectionAddress">{endpoint(node)}</span>
      </div>
      <div className="topologyActions">
        <button className="mapAction" type="button" onClick={() => direct(node.id)}><Focus size={15} />只看直连</button>
        <button className="textButton" type="button" onClick={() => openTopologyNode(node.id)}>节点详情<ChevronRight size={14} /></button>
        {cancel}
      </div>
    </div>;
  }
  if (pair) {
    const a = graph.byId.get(item?.link.local_node_id ?? pair.local_node_id)!;
    const b = graph.byId.get(item?.link.peer_node_id ?? pair.peer_node_id)!;
    const detail = item ? { ...pair, links: [item.link], link_count: 1 } : pair;
    return <div className="topologyBar selectedBar">
      <div className="selectionSummary" role="status">
        <span className="selectedEnds">
          <button className="textButton" type="button" title={a.name + " 的直连关系"} onClick={() => direct(a.id)}>{a.name}</button>
          <ArrowLeftRight size={14} />
          <button className="textButton" type="button" title={b.name + " 的直连关系"} onClick={() => direct(b.id)}>{b.name}</button>
        </span>
        {item && <span className="selectedInterface">{item.link.local_interface_name} ↔ {item.link.peer_interface_name}</span>}
        <Status tone={item?.tone ?? pair.tone} label={item?.label} />
        <span>{item?.caption ?? pairCaption(pair)}</span>
      </div>
      <div className="topologyActions">
        <button className="mapAction" type="button" onClick={() => openTopologyEdge(detail)}>
          {detail.link_count > 1 ? `查看 ${detail.link_count} 条链路` : "链路详情"}<ChevronRight size={14} />
        </button>
        {cancel}
      </div>
    </div>;
  }
  return <div className="topologyBar idleBar">
    <NodePicker title="定位节点" graph={graph} pick={(id) => explorer.lock(id, true)} />
    {canFit && <select className="topologyPicker layoutPicker" aria-label="全网布局"
      title="按地域相对方位或直连关系排布。手动固定的位置优先。"
      value={explorer.geographic ? "geo" : "network"}
      onChange={(event) => explorer.setGeographic(event.currentTarget.value === "geo")}>
      <option value="geo">地域拟合</option>
      <option value="network">按连接布局</option>
    </select>}
    <span className="pairCount" title={pinned ? "还原拓扑可清除手动位置" : undefined}>
      {graph.pairs.length} 对直连节点{pinned > 0 && ` · ${pinned} 个位置已固定`}
    </span>
    <TopologyLegend />
  </div>;
}
