import { useMemo, useState } from "react";
import { ArrowLeft, ChevronRight, Crosshair, Link2, Search } from "lucide-react";
import { NodeIcon } from "../NodeDirectory";
import { TopologyLegend } from "../NetworkOverview";
import { regionKey, regionOptionName } from "../regions";
import { endpoint, neighbor, pairCaption, toneText, type Relationship } from "./graph";
import { NodePicker } from "./Controls";
import type { ExplorerProps } from "./useExplorer";

export function DirectView({ explorer, openTopologyNode, openTopologyEdge }: ExplorerProps) {
  const { anchor, graph, back, direct } = explorer;
  const [hover, setHover] = useState("");
  const [query, setQuery] = useState("");
  const adjacent = graph.adjacent.get(anchor.id)!;
  // 初次进入时将异常排在前面。监测变化只更新原位读数，不在操作中交换对端。
  const order = useMemo(() => Array.from(adjacent.values())
    .sort((a, b) => b.failed - a.failed || b.warnings - a.warnings)
    .map((pair) => pair.id), [graph.structure, anchor.id]);
  const peer = (pair: Relationship) => graph.byId.get(neighbor(pair, anchor.id))!;
  const links = order.map((id) => graph.byPair.get(id)!);
  const count = links.reduce((n, pair) => n + pair.link_count, 0);
  const dense = links.length > 10;
  const rows = Math.ceil(links.length / 2);
  const keyword = query.trim().toLowerCase();
  const shown = dense && keyword ? links.filter((p) => {
    const node = peer(p);
    return [node.name, node.region, regionKey(node), regionOptionName(node.region ?? ""), endpoint(node),
      ...p.links.flatMap((l) => [l.local_interface_name, l.peer_interface_name])]
      .some((value) => value?.toLowerCase().includes(keyword));
  }) : links;

  function card(pair: Relationship) {
    const node = peer(pair);
    const status = pairCaption(pair);
    return <div key={pair.id} className={`peerTile ${pair.tone}`} data-neighbor={node.id}
      data-faded={!!hover && hover !== pair.id} onPointerEnter={(e) => { if (e.pointerType !== "touch") setHover(pair.id); }}
      onPointerLeave={() => setHover("")} onFocus={() => setHover(pair.id)} onBlur={() => setHover("")}>
      <button type="button" className="peerSelect" onClick={() => direct(node.id)}
        aria-description={`查看 ${node.name} 的直连关系，当前有 ${pair.link_count} 条链路，${pair.description}`}>
        <strong title={node.name}><i />{node.name}</strong>
        <span>{status}</span>
      </button>
      <button type="button" className="peerDetail" onClick={() => openTopologyEdge(pair)}
        aria-label={`${pair.link_count > 1 ? "×" + pair.link_count + " " : ""}${anchor.name} 与 ${node.name} 的链路详情`} title={`${toneText[pair.tone]} · 查看链路详情`}>
        {pair.link_count > 1 ? "×" + pair.link_count : <Link2 size={15} />}
      </button>
    </div>;
  }

  function branches(side: "left" | "right") {
    const items = side === "left" ? links.slice(0, rows) : links.slice(rows);
    if (!items.length) return null;
    return <>
      <div className={`directPeers ${side}`}>{items.map(card)}</div>
      <svg className={`directWires ${side}`} height={rows * 86} viewBox={`0 0 100 ${rows * 86}`} preserveAspectRatio="none" aria-hidden="true">
        {items.map((pair, i) => {
          const offset = i - (items.length - 1) / 2;
          const y0 = rows * 43 + offset * 19;
          const y1 = rows * 43 + offset * 86;
          const d = `M0 ${y0} C50 ${y0} 50 ${y1} 100 ${y1}`;
          return <g className={`topologyEdge ${pair.tone}`} key={pair.id} data-faded={!!hover && hover !== pair.id}>
            <path d={d} className="react-flow__edge-path" />
            {(pair.tone === "healthy" || pair.tone === "warning") && <g className="edgeSignal">
              <path d={d} className="signalHead" pathLength="100" />
            </g>}
          </g>;
        })}
      </svg>
    </>;
  }

  return <>
    <div className="topologyBar directBar">
      {back && <button className="toolButton" type="button" title="上一个节点" aria-label="上一个节点" onClick={back}><ArrowLeft size={16} /></button>}
      <NodePicker graph={graph} title="选择直连节点" value={anchor.id} pick={direct} />
      <span className="pairCount" role="status">{adjacent.size} 个对端 · {count} 条链路</span>
      <button type="button" className="mapAction" onClick={() => explorer.lock(anchor.id, true)}>
        <Crosshair size={15} />在全网定位
      </button>
    </div>
    <div className="topologyScroll directField">
      <div className="directTree" data-list={dense || !links.length} data-single={links.length === 1}>
        <button type="button" className="directCenter" aria-description="打开节点详情" onClick={() => openTopologyNode(anchor.id)}>
          <NodeIcon node={anchor} />
          <strong>{anchor.name}<ChevronRight size={13} /></strong>
          <span>{endpoint(anchor)}</span>
        </button>
        {dense || !links.length ? <>
          {dense && <label className="searchBox"><Search size={15} />
            <input type="search" aria-label="筛选直连对端" placeholder="搜索对端、地域或接口" value={query}
              onChange={(event) => setQuery(event.currentTarget.value)} />
          </label>}
          {shown.length ? <div className="directGrid">{shown.map(card)}</div>
            : <div className="empty">{dense ? "没有匹配的直连对端" : "此节点暂无受管的直连链路"}</div>}
        </> : <>{branches("left")}{branches("right")}</>}
      </div>
    </div>
    <div className="topologyFoot"><TopologyLegend /><span>延迟 / 丢包率</span></div>
  </>;
}
