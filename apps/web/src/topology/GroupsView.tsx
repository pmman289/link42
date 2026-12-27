import { useMemo, useState, type FormEvent } from "react";
import { ArrowLeftRight, Pencil, Users } from "lucide-react";
import { regionDescription, regionKey } from "../regions";
import { GroupMap } from "./GroupMap";
import { groupNames, groupNetwork, type Bundle, type GroupBy, type NodeLabels } from "./groups";
import { pairCaption } from "./graph";
import { Status } from "./Controls";
import type { Explorer } from "./useExplorer";

function GroupLabelEditor({ explorer, close }: { explorer: Explorer; close: () => void }) {
  const { graph, labels, saveLabels } = explorer;
  const [draft, update] = useState(labels);
  function save(event: FormEvent) {
    event.preventDefault();
    const next: NodeLabels = {};
    for (const { id } of graph.nodes) {
      const carrier = draft[id]?.carrier.trim() || "";
      const tag = draft[id]?.tag.trim() || "";
      if (carrier || tag) next[id] = { carrier, tag };
    }
    saveLabels(next);
    close();
  }
  return <form className="groupLabelEditor" onSubmit={save} onKeyDown={(e) => {
    if (e.key === "Escape" && !e.nativeEvent.isComposing) { e.preventDefault(); close(); }
  }}>
    <div className="topologyBar">
      <span>仅保存在当前浏览器，留空可清除分组。</span>
      <div className="topologyActions">
        <button className="textButton" type="button" onClick={close}>取消</button>
        <button type="submit">保存分组</button>
      </div>
    </div>
    <div className="topologyScroll">
      {graph.nodes.map(({ id, name }) => <div className="groupLabelRow" key={id}>
        <strong>{name}</strong>
        {(["carrier", "tag"] as const).map((field) => {
          const label = field === "tag" ? "自定义标签" : "运营商";
          return <input key={field} type="text" placeholder={label} maxLength={40}
            aria-label={name + " 的" + label} value={draft[id]?.[field] ?? ""}
            onChange={(e) => update({ ...draft, [id]: { ...(draft[id] ?? { carrier: "", tag: "" }), [field]: e.currentTarget.value } })} />;
        })}
      </div>)}
    </div>
  </form>;
}

function GroupLinks({ title, bundle, explorer }: { title: string; bundle: Bundle; explorer: Explorer }) {
  if (!bundle.count) return null;
  return <div className="clusterInfo">
    <h3>{title} <span>{bundle.count}</span></h3>
    <div className="clusterLinks">
      {bundle.pairs.slice().sort((a, b) => b.failed - a.failed || b.warnings - a.warnings).map((pair) => (
        <button type="button" key={pair.id} onClick={() => explorer.trace(pair)} title={pair.description}>
          <span>{explorer.graph.byId.get(pair.local_node_id)!.name}</span>
          <ArrowLeftRight size={12} />
          <span>{explorer.graph.byId.get(pair.peer_node_id)!.name}</span>
          <Status tone={pair.tone} label={pairCaption(pair)} />
        </button>
      ))}
    </div>
  </div>;
}

export function GroupsView({ explorer }: { explorer: Explorer }) {
  const { graph, groupBy, groupKey, labels, group, transient } = explorer;
  const [editing, setEditing] = useState(false);
  const showOriginal = groupBy === "original" || graph.nodes.some((node) => regionKey(node) !== (node.region?.trim() || ""));
  const data = useMemo(() => groupNetwork(graph, groupBy, labels), [graph, groupBy, labels]);
  const selected = data.groups.find((g) => g.key === groupKey) ?? data.groups[0];
  if (editing) return <GroupLabelEditor explorer={explorer} close={() => setEditing(false)} />;
  return <>
    <div className="topologyBar groupBar">
      <select className="topologyPicker" value={groupBy} aria-label="拓扑分组方式"
        onChange={(event) => group("", event.currentTarget.value as GroupBy)}>
        {Object.entries(groupNames).filter(([value]) => value !== "original" || showOriginal)
          .map(([value, label]) => <option key={value} value={value}>{label}</option>)}
      </select>
      <span>{groupBy === "region" ? "自动归并 " : ""}{data.groups.length} 组 · 组内 {graph.byLink.size - data.crossCount} 条 · 跨组 {data.crossCount} 条</span>
      <button className="mapAction" type="button" onClick={() => setEditing(true)} title="编辑运营商和自定义标签">
        <Pencil size={13} />编辑分组标签
      </button>
    </div>
    <div className="topologyScroll">
      {transient && <p role="status" className="groupNotice">当前浏览器无法保存分组。本次编辑仅在当前页面有效。</p>}
      <GroupMap data={data} chosen={selected.key} select={(item) => group(item.key)} />
      <div className="clusterInfo">
        <h3><Users size={14} />{selected.name} <span>{selected.members.length}</span></h3>
        <div className="clusterMembers">
          {selected.members.map((node) => <button type="button" key={node.id}
            title={regionDescription(node)} aria-description="查看直连关系" onClick={() => explorer.direct(node.id)}>
            {node.name}{groupBy === "region" && node.region?.trim() && node.region.trim() !== selected.name &&
              <small>{node.region.trim()}</small>}<b>{graph.adjacent.get(node.id)?.size}</b>
          </button>)}
        </div>
      </div>
      <GroupLinks title="跨组链路" bundle={selected.outside} explorer={explorer} />
      <GroupLinks title="组内链路" bundle={selected.inside} explorer={explorer} />
    </div>
  </>;
}
