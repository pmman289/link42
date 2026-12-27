import {
  Activity, ArrowLeft, ArrowUpRight, Box, ChevronDown, ChevronRight, Cpu, GitBranch, Globe2, HeartPulse, Import, Info,
  MapPin, Pencil, Plug, Plus, Unplug, Upload,
} from "lucide-react";
import { formatDateTime } from "./dateTime";
import { NodeIcon } from "./NodeDirectory";
import { ProtocolTag } from "./NetworkOverview";
import {
  connectionEndpointByRole, connectionEndpointForNode, connectionPeerEndpointForNode,
  greProtocolString, isNodeSelectable, statusLabel, statusNames,
} from "./networkOverview";
import { nodeEndpointOptions } from "./nodeForms";
import { regionDescription } from "./regions";
import { formatLoss, liveReading, probeReading } from "./topologyState";
import type { ConnectionEndpointItem, ConnectionItem, ImportCandidate, NodeItem } from "./types";

type Props = {
  node: NodeItem;
  system: string;
  allowManaged: boolean;
  connections: ConnectionItem[];
  loading: boolean;
  readError: string;
  retry: () => void;
  pluginCount: number;
  pluginError?: string;
  loadingPlugins?: boolean;
  canOpenPlugins: boolean;
  importMessage: string;
  candidates: ImportCandidate[];
  expanded: boolean;
  scanning: boolean;
  importBusy?: boolean;
  pending: (candidate: ImportCandidate) => boolean;
  toggleCandidates: () => void;
  onImport: (candidate: ImportCandidate) => void;
  onScan: () => void;
  onBack: () => void;
  onEdit: () => void;
  onPlugins: () => void;
  onManual: () => void;
  onManaged: () => void;
  onConfigure: (connection: ConnectionItem, endpoint: ConnectionEndpointItem | null) => void;
  onMonitor: (connection: ConnectionItem, endpoint: ConnectionEndpointItem | null) => void;
};

function Connections({ node, connections, onConfigure, onMonitor, loading }: Pick<Props,
  "node" | "connections" | "onConfigure" | "onMonitor" | "loading">) {
  if (loading) return <div className="emptyLinks" role="status">正在读取连接…</div>;
  if (!connections.length) return (
    <div className="emptyLinks">
      <Unplug size={24} />
      <div><strong>此节点尚未配置连接</strong><p>连接已接入的节点请选择受管连接，连接外部对端请选择手动创建。</p></div>
    </div>
  );
  return (
    <div className="connectionsList">
      <div className="connectionHead">
        <span>接口与对端</span><span>协议</span><span>运行状态</span>
        <span className="metricColumns"><span>延迟</span><span>丢包率</span><span>稳定度</span></span>
      </div>
      {connections.map((item) => {
        const local = connectionEndpointForNode(item, node.id) || connectionEndpointByRole(item, "local");
        const peer = connectionPeerEndpointForNode(item, node.id) || connectionEndpointByRole(item, "peer");
        const name = local?.interface_name || item.name;
        const other = peer?.node_name || peer?.interface_name || greProtocolString(local, "peer_interface_name") || "外部对端";
        const summary = local?.monitor_summary;
        const data = liveReading(summary);
        const tone = item.status === "running" ? "healthy" : item.status === "failed" ? "critical"
          : ["stopped", "unknown"].includes(item.status) ? "unknown" : "warning";
        return (
          <div key={item.connection_ref} className="connectionLine"
            data-config-id={item.protocol_type === "wireguard" ? local?.id : undefined}
            data-connection-ref={item.protocol_type === "gre" ? item.connection_ref : undefined}>
            <button type="button" className="connectionOpen" onClick={() => onConfigure(item, local)}>
              <span className="endpointName">
                <strong>{name}{item.source === "imported" && !item.managed && <small className="observeLabel">仅观察</small>}</strong>
                <small title={other}><ArrowUpRight size={12} />{other}{peer?.node_name && peer.interface_name && ` · ${peer.interface_name}`}</small>
              </span>
              <ProtocolTag protocol={item.protocol_type} />
              <span className={`qualityTag ${tone}`}><i />{statusLabel(item.status)}</span>
              <ChevronRight size={15} />
            </button>
            <button type="button" className={`connectionMonitor ${data?.status || ""}`}
              title="查看链路延迟统计" onClick={() => onMonitor(item, local)}>
              <span className="srOnly">{name} 的链路延迟统计</span>
              {data ? (
                <span className="metricColumns">
                  <span><small>延迟</small>{probeReading(data)}</span>
                  <span className={data.packet_loss > 0 ? "lossReading" : ""}><small>丢包</small>{formatLoss(data.packet_loss)}</span>
                  <span><small>稳定度</small>{data.stability_score}</span>
                </span>
              ) : <span>{summary?.enabled === false ? "已暂停" : summary ? "等待采样" : "配置监测"}</span>}
              <Activity size={16} />
            </button>
          </div>
        );
      })}
    </div>
  );
}

export default function NodeWorkspace(props: Props) {
  const { node, candidates, scanning, expanded, connections, importMessage } = props;
  const online = isNodeSelectable(node);
  const addresses = nodeEndpointOptions(node);
  return (
    <>
      <button type="button" className="textButton backOverview" onClick={props.onBack}><ArrowLeft size={16} />返回概览</button>
      <section className="dashboardCard nodeProfile">
        <header>
          <NodeIcon node={node} />
          <div>
            <div className="nodeTitle">
              <h2>{node.name}</h2>
              <span className={`qualityTag ${online ? "healthy" : "unknown"}`}><i />{statusNames[node.status] || node.status}</span>
            </div>
            <span className="location"><MapPin size={13} />{regionDescription(node)}<i />ID {node.id}</span>
          </div>
          <button type="button" className="secondary" onClick={props.onEdit} title="编辑节点" aria-label="编辑节点">
            <Pencil size={15} /><span>编辑节点</span>
          </button>
        </header>
        <dl className="nodeFacts">
          <div>
            <dt><Globe2 size={14} />入口地址</dt>
            <dd className="nodeAddresses">
              {addresses.length < 2 ? addresses[0] || "未配置" : (
                <details>
                  <summary>{addresses[0]}<span>+{addresses.length - 1}<ChevronDown size={12} /></span></summary>
                  {addresses.slice(1).map((address) => <p key={address}>{address}</p>)}
                </details>
              )}
            </dd>
          </div>
          <div><dt><Cpu size={14} />运行环境</dt><dd>{props.system}</dd></div>
          <div><dt><Box size={14} />Agent 版本</dt><dd>{node.agent_version || "未上报"}</dd></div>
          <div><dt><HeartPulse size={14} key={node.last_seen_at} className={online ? "beat" : ""} />最近心跳</dt><dd>{formatDateTime(node.last_seen_at)}</dd></div>
        </dl>
        {!online && <div className="formNotice" role="status">Agent 已离线，暂时无法修改或部署配置。</div>}
      </section>
      <section className="dashboardCard nodeConnections">
        <div className="cardHeader">
          <h2><GitBranch size={18} />连接配置<span className="countLabel">{connections.length}</span></h2>
          <div className="actionRow" role="group" aria-label="创建连接">
            <button type="button" className="secondary" disabled={!online} onClick={props.onManual}>
              <Plus size={16} />手动创建连接
            </button>
            <button type="button" disabled={!online || !props.allowManaged} onClick={props.onManaged}
              title={props.allowManaged ? "创建受管连接" : "还需要另一个在线节点"}>
              <GitBranch size={16} />创建受管连接
            </button>
          </div>
        </div>
        {props.loading && props.readError ? (
          <div className="syncIssue" role="alert">
            <span>{props.readError}</span>
            <button type="button" className="textButton" onClick={props.retry}>重新读取连接</button>
          </div>
        ) : <Connections {...props} />}
        {online && !props.allowManaged && <p className="workspaceHint"><Info size={14} />另一个节点上线后，即可创建受管连接。</p>}
      </section>
      <section className="dashboardCard nodeUtilities">
        <div className="nodeUtility">
          <span className="statIcon violet"><Import size={18} /></span>
          <div><h3>导入配置</h3><p>{importMessage || "扫描本机已有的 WireGuard 配置"}</p></div>
          {!importMessage && <button type="button" className="secondary" onClick={props.onScan} disabled={!online || scanning || props.importBusy}>
            <Upload size={15} />{scanning ? "扫描中" : "扫描现有 wg-quick"}
          </button>}
        </div>
        <div className="nodeUtility">
          <span className="statIcon blue"><Plug size={18} /></span>
          <div><h3>节点插件</h3><p>{props.pluginError || (props.loadingPlugins ? "正在读取插件…"
            : props.pluginCount > 0 ? `${props.pluginCount} 个可用插件` : "暂无可用插件")}</p></div>
          {props.pluginError
            ? <button type="button" className="secondary" onClick={props.retry} disabled={!online || props.loadingPlugins}>重新读取插件</button>
            : <button type="button" className="secondary" onClick={props.onPlugins} disabled={!online || !props.canOpenPlugins}>
              打开插件<ChevronRight size={15} />
            </button>}
        </div>
      </section>
      {!importMessage && candidates.length > 0 && (
        <section className="candidateList dashboardCard">
          <button type="button" className="candidateToggle" aria-expanded={expanded} onClick={props.toggleCandidates}>
            <span>{expanded ? <ChevronDown size={16} /> : <ChevronRight size={16} />}<strong>扫描到的 wg-quick 配置</strong></span>
            <small>{candidates.length} 个</small>
          </button>
          {expanded && candidates.map((candidate) => (
            <div key={candidate.id} className="candidate">
              <div>
                <strong>{candidate.interface_name}</strong><span>{candidate.path}</span>
                {candidate.warnings.length > 0 && <small>{candidate.warnings.join("、")}</small>}
              </div>
              <button type="button" disabled={candidate.imported || !online || scanning || props.importBusy || props.pending(candidate)}
                onClick={() => props.onImport(candidate)}>
                {candidate.imported ? "已导入" : props.pending(candidate) ? "导入中" : "导入"}
              </button>
            </div>
          ))}
        </section>
      )}
    </>
  );
}
