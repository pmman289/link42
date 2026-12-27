import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { flushSync } from "react-dom";
import { ArrowUpFromLine, ChevronDown, MapPin, Pencil, Plus, Router, Search, Server, ServerOff, X } from "lucide-react";
import type { NodeItem } from "./types";
import { filterNodes, isNodeSelectable, nodeLocation, platformName, statusNames, type NodeFilter } from "./networkOverview";
import { nodeEndpointOptions } from "./nodeForms";
import { regionKey } from "./regions";

type Props = {
  nodes: NodeItem[];
  activeId: number | null;
  ready: boolean;
  syncIssue: ReactNode;
  onExpand: () => void;
  onSelect: (node: NodeItem) => void;
  onEdit: (id: number) => void;
  onAdd: () => void;
  onUpgrade: () => void;
};

const options = [
  { value: "all", label: "全部" },
  { value: "online", label: "在线" },
  { value: "unavailable", label: "未在线" },
] as const;

export function NodeIcon({ node }: { node: Pick<NodeItem, "agent_platform" | "status"> }) {
  const Icon = platformName(node) === "OpenWrt" ? Router : node.status === "offline" ? ServerOff : Server;
  return (
    <span className={`nodeIcon ${isNodeSelectable(node) ? "online" : ""}`} data-server={Icon === Server} aria-hidden="true">
      <Icon size={18} /><i />
    </span>
  );
}

export function NodeDirectory({ nodes, activeId, ready, syncIssue, onExpand, onSelect, onEdit, onAdd, onUpgrade }: Props) {
  const [filter, setFilter] = useState<NodeFilter>("all");
  const [search, setSearch] = useState("");
  const [collapsed, setCollapsed] = useState<Set<string>>(new Set());
  const input = useRef<HTMLInputElement>(null);
  const directory = useRef<HTMLElement>(null);
  const { groups, count, online } = useMemo(() => filterNodes(nodes, search, filter), [nodes, search, filter]);
  const totals = { all: count, online, unavailable: count - online };

  useEffect(() => {
    function shortcut(event: KeyboardEvent) {
      if (event.key !== "/" || event.isComposing || event.altKey || event.metaKey || event.ctrlKey ||
          event.defaultPrevented || !nodes.length || !input.current || input.current.closest("[inert]") ||
          document.querySelector("[role=dialog]") || (event.target instanceof Element &&
            event.target.closest("input,textarea,select,[contenteditable=true]"))) return;
      if (!input.current.getClientRects().length) {
        // 桌面端可直接展开搜索。手机在其他标签页时保留当前工作区。
        if (window.matchMedia("(max-width: 850px)").matches) return;
        flushSync(onExpand);
      }
      event.preventDefault();
      input.current.focus();
      input.current.select();
    }
    window.addEventListener("keydown", shortcut);
    return () => window.removeEventListener("keydown", shortcut);
  }, [nodes.length, onExpand]);

  useEffect(() => {
    if (activeId) directory.current?.querySelector(`[data-node-id="${activeId}"]`)?.scrollIntoView({ block: "nearest" });
  }, [activeId]);

  function toggle(region: string) {
    setCollapsed((previous) => {
      const next = new Set(previous);
      if (next.has(region)) next.delete(region);
      else next.add(region);
      return next;
    });
  }

  return (
    <nav id="node-directory" data-empty={ready && nodes.length === 0} className="nodeDirectory" ref={directory} aria-label="节点列表">
      <header className="directoryTools">
        <div className="directoryTitle">
          <h2>节点列表</h2>
          {ready && nodes.length > 0 && <button type="button" className="textButton directoryUpgrade"
            onClick={onUpgrade}><ArrowUpFromLine size={15} />批量升级</button>}
          <button className="addNode" type="button" onClick={onAdd}><Plus size={16} />添加节点</button>
        </div>
        {syncIssue}
        <div className="searchBox">
          <Search size={16} />
          <input type="search" ref={input} value={search} aria-keyshortcuts="/" aria-label="搜索节点"
            placeholder="搜索名称、IP 或地域" spellCheck={false}
            onChange={(event) => setSearch(event.currentTarget.value)}
            onKeyDown={(event) => {
              if (event.nativeEvent.isComposing || event.key !== "Enter") return;
              if (groups.length === 1 && groups[0].items.length === 1) {
                onSelect(groups[0].items[0]);
              }
            }} />
          {search ? <button type="button" className="toolButton" onClick={() => { setSearch(""); input.current?.focus(); }}
            aria-label="清除节点搜索"><X size={14} /></button> : <kbd aria-hidden="true">/</kbd>}
        </div>
        <div className="filterSegments" role="group" aria-label="在线状态">
          {options.map(({ value, label }) => (
            <button type="button" key={value} aria-pressed={filter === value} onClick={() => setFilter(value)}>
              {label} <span>{totals[value]}</span>
            </button>
          ))}
        </div>
      </header>
      <div className="directoryBody">
        {!ready ? <div className="directoryMessage" role="status">{syncIssue ? "节点列表暂时不可用" : "正在读取节点…"}</div> :
          groups.length === 0 ? (
            <div className="directoryMessage" role="status">
              {nodes.length ? <><Search size={21} /><strong>没有匹配的节点</strong>
                <button type="button" className="textButton" onClick={() => { setSearch(""); setFilter("all"); }}>清除筛选</button></>
                : <><Server size={23} /><strong>还没有节点</strong><span>节点会按地域分组显示。</span></>}
            </div>
          ) : groups.map(({ region, items }) => {
            const key = regionKey(items[0]);
            const closed = !search.trim() && collapsed.has(key);
            return (
              <section key={key} className="nodeGroup">
                <button type="button" className="groupToggle" aria-expanded={!closed} onClick={() => toggle(key)}
                  disabled={Boolean(search.trim())}>
                  <MapPin size={13} /><span>{region}</span><small>{items.length}</small>
                  {!search.trim() && <ChevronDown size={14} />}
                </button>
                <div className="groupItems" aria-hidden={closed} {...(closed ? { inert: "" } : {})}>
                  <div>
                    {items.map((node) => {
                      const online = isNodeSelectable(node);
                      const active = node.id === activeId;
                      const addresses = nodeEndpointOptions(node);
                      return (
                        <div key={node.id} data-node-id={node.id}
                          className={`directoryNode ${active ? "current" : ""} ${online ? "" : "offline"}`}>
                        <button type="button" className="nodeHeader"
                            aria-current={active ? "page" : undefined}
                          title={online ? addresses.join(", ") || node.name : "打开节点设置，可更新凭据或退役离线节点"}
                          onClick={() => onSelect(node)}>
                            <NodeIcon node={node} />
                            <span className="nodeText">
                              <strong>{node.name}</strong>
                              <small>{node.region?.trim() && node.region.trim() !== key ? node.region.trim() + " · " : ""}{nodeLocation(node)}</small>
                            </span>
                            <span className={online ? "srOnly" : "offlineLabel"}>{statusNames[node.status] || node.status}</span>
                          </button>
                          <button type="button" className="toolButton nodeEditButton" title="编辑节点" aria-label={`编辑节点 ${node.name}`}
                            onClick={() => onEdit(node.id)}><Pencil size={14} /></button>
                        </div>
                      );
                    })}
                  </div>
                </div>
              </section>
            );
          })}
      </div>
    </nav>
  );
}
