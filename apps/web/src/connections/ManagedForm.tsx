import { useState, type FormEvent } from "react";
import { Check, GitBranch } from "lucide-react";
import { api, apiWithRevision, revisionHeaders } from "../api";
import { useNetwork } from "../console/useNetwork";
import { useNotify } from "../console/useOperations";
import { useResource } from "../console/useResource";
import { Field, FormSection } from "../Fields";
import { managedWireGuardFormRule } from "../formRules";
import { prepareForm } from "../formValidation";
import { isNodeSelectable } from "../networkOverview";
import type { ConfigItem, ManagedLink, NodeItem, PeerItem } from "../types";
import { MiddlewareFields } from "../WireGuardFields";
import { activeMiddleware, clearSubmittedKey, managedInterfacePayload, middlewareDraft } from "../wireguardForms";
import { canReplace, endpointMismatch, managedDraft, multiplePeerImport, replacementOptions } from "./managedDraft";
import { EndpointFields, SharedLinkFields } from "./ManagedFields";

type Props = {
  node: NodeItem;
  busy: boolean;
  run: (work: () => Promise<void>) => void;
} & (
  | { link: ManagedLink; revision: string | null; replaceId?: never; saved: (link: ManagedLink, revision: string | null) => void }
  | { link?: undefined; replaceId?: number; created: (local: ConfigItem, peer: ConfigItem) => void }
);

function replacementPath(id: number | null) {
  return id ? `/api/wireguard/configs/${id}/peer` : null;
}

/** 对端候选、旧 Peer 和替换授权只属于选中的一组接口。切换后立刻丢弃旧值。 */
export function ManagedForm(props: Props) {
  const { node, link, busy, run } = props;
  const { nodes, configs } = useNetwork();
  const notify = useNotify();
  const [peerId, setPeerId] = useState<number | null>(link?.peer_interface.node_id ?? null);
  const [localId, setLocalId] = useState(props.replaceId ?? null);
  const [localImportPeerId, bindImportedPeer] = useState<number | null>(null);
  const [remoteId, setRemoteId] = useState<number | null>(null);
  const [middleware, change] = useState(() => middlewareDraft(link?.middleware));
  const [portRevision, refreshPorts] = useState(0);
  const peerNode = nodes.find((item) => item.id === peerId);
  const options = nodes.filter((item) => item.id !== node.id && isNodeSelectable(item));
  const remote = useResource<ConfigItem[]>(!link && peerId ? `/api/nodes/${peerId}/wireguard/configs` : null);
  const localOptions = configs.data?.filter((item) => item.node_id === node.id && canReplace(item)) ?? [];
  const remoteOptions = remote.data?.filter((item) => item.node_id === peerId && canReplace(item)) ?? [];
  const multi = configs.data?.some(multiplePeerImport) || remote.data?.some(multiplePeerImport);
  const localConfig = localOptions.find((item) => item.id === localId);
  const remoteConfig = remoteOptions.find((item) => item.id === remoteId);
  const localPeer = useResource<PeerItem | null>(replacementPath(localConfig?.id ?? null), undefined, localConfig?.revision);
  const remotePeer = useResource<PeerItem | null>(replacementPath(remoteConfig?.id ?? null), undefined, remoteConfig?.revision);
  const localImport = { config: localConfig, peer: localPeer.data };
  const peerImport = { config: remoteConfig, peer: remotePeer.data };
  const draft = managedDraft({ node, peerNode, link, localImport, peerImport, localImportPeerId });
  const replacing = !!(localId || remoteId);
  const mismatch = endpointMismatch(localImport, peerNode) || endpointMismatch(peerImport, node);
  const missing = (localId && configs.data && !localConfig) || (remoteId && remote.data && !remoteConfig);
  const loading = !!(localId && (configs.loading || localPeer.loading)) || !!(remoteId && (remote.loading || remotePeer.loading));
  const errors = [
    { query: configs, label: "本端导入列表" }, { query: remote, label: "对端导入列表" },
    { query: localPeer, label: "本端 Peer 参数" }, { query: remotePeer, label: "对端 Peer 参数" },
  ].filter(({ query }) => query.error && !query.loading);
  const online = isNodeSelectable(node);
  const peerOnline = !!peerNode && isNodeSelectable(peerNode);
  const ready = online && peerOnline && !missing && !loading && !(replacing && errors.length) && !(localId && !remoteId);
  // 列表和详情的请求状态不能改变字段身份，否则切换加载状态就会清空已编辑的草稿。
  const local = `local-${node.id}-${localId ?? 0}-${localConfig?.revision ?? ""}`;
  const peer = `peer-${peerId ?? 0}-${remoteId ?? 0}-${remoteConfig?.revision ?? ""}`;
  const scope = { local, peer, pair: local + "-" + peer, portRevision };
  const fields = { draft, middleware, scope, disabled: !online || busy, editing: !!link };
  const remoteHint = !peerOnline ? "请先选择对端节点" : remote.loading ? "正在读取…"
    : remote.error ? "读取失败，请重试" : localId ? "选择对应的导入配置" : "不替换";

  function choosePeer(id: number | null) {
    if (peerId === id) return;
    if (localId && !localImportPeerId) bindImportedPeer(id);
    setPeerId(id);
    setRemoteId(null);
    change(middlewareDraft());
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const middlewareType = activeMiddleware(middleware);
    const values = prepareForm(form, managedWireGuardFormRule, notify, { middlewareType, requirePeerNode: !link });
    if (!values) return;
    run(async () => {
      if (!ready || !peerId) throw new Error("请确认双方节点均在线，并重新核对所选导入配置。");
      const payload = managedInterfacePayload(values, middlewareType);
      if (props.link) {
        const result = await apiWithRevision<ManagedLink>(`/api/wireguard/configs/${props.link.local_interface.id}/managed-link`, {
          method: "PATCH", headers: revisionHeaders(props.revision), body: JSON.stringify(payload),
        });
        clearSubmittedKey(form, values, "udp2raw_password");
        if (form.isConnected) {
          // 主控可能为清空的监听字段补回原端口，保存后即使端口号没变也要显示实际值。
          refreshPorts((version) => version + 1);
          props.saved(result.data, result.revision);
        }
      } else {
        const authorization = replacementOptions(values, localId, remoteId, mismatch);
        const versions = replacing ? `${localConfig?.revision ?? "-"}.${remoteConfig?.revision ?? "-"}` : null;
        const result = await api<Pick<ManagedLink, "local_interface" | "peer_interface">>(
          `/api/nodes/${node.id}/wireguard/managed-links`, {
            method: "POST",
            headers: revisionHeaders(versions),
            body: JSON.stringify({ ...payload, peer_node_id: peerId, ...authorization }),
          });
        if (form.isConnected) props.created(result.local_interface, result.peer_interface);
      }
    });
  }

  return (
    <form className="gridForm describedForm" onSubmit={submit}>
      {!link && <FormSection title="节点与导入" hint="只在接管现有连接时选择导入配置。普通新建保留“不替换”。">
        <Field label="对端节点" wide hint="切换节点会清空对端设置、双方路由、中间层和替换确认。">
          <select name="peer_node_id" required value={peerId ?? ""} disabled={!online || busy}
            onChange={(event) => choosePeer(Number(event.currentTarget.value) || null)}>
            <option value="">选择节点</option>
            {options.map((item) => <option key={item.id} value={item.id}>{item.name}</option>)}
          </select>
        </Field>
        <Field label="替换本端导入配置">
          <select value={localId ?? ""} disabled={!online || busy || configs.loading} aria-busy={configs.loading}
            onChange={(event) => {
              setLocalId(Number(event.currentTarget.value) || null);
              bindImportedPeer(peerId);
            }}>
            <option value="">{configs.loading ? "正在读取…" : "不替换"}</option>
            {localOptions.map((item) => <option key={item.id} value={item.id}>{item.name}</option>)}
          </select>
        </Field>
        <Field label="替换对端导入配置" hint={localId ? "本端转为受管连接时须选择对应的对端配置。" : undefined}>
          <select value={remoteId ?? ""} required={!!localId} disabled={!online || busy || !peerOnline || remote.loading || !remote.data}
            aria-busy={remote.loading} onChange={(event) => setRemoteId(Number(event.currentTarget.value) || null)}>
            <option value="">{remoteHint}</option>
            {remoteOptions.map((item) => <option key={item.id} value={item.id}>{item.name}</option>)}
          </select>
        </Field>
        {peerId && !peerOnline && <div role="alert" className="syncIssue wideField">对端已离线，请重新选择在线节点。</div>}
        {peerOnline && remote.loading && <p role="status" className="wideField formNotice">正在读取{peerNode.name}的导入列表…</p>}
        {peerOnline && localId && remote.data && !remoteOptions.length &&
          <p role="status" className="wideField formNotice">{peerNode.name}没有可替换的导入配置。请先在对端导入，或切换节点。</p>}
        {multi && <p className="wideField formNotice">仅显示可替换的导入记录。包含多个 Peer 的配置需要先拆分为点对点连接。</p>}
        {!!missing && <div role="alert" className="syncIssue wideField">所选导入记录已变化，请重新选择。</div>}
        {errors.map(({ query, label }) => <div key={label} role="alert" className="syncIssue wideField">
          <span>{label}读取失败。{query.error}</span>
          <button type="button" className="textButton" onClick={() => void query.refresh(true)}>重试{label}</button>
        </div>)}
        {loading && <div role="status" className="empty wideField">正在读取导入参数…</div>}
      </FormSection>}
      <EndpointFields {...fields} />
      <MiddlewareFields key={scope.pair} value={middleware} change={change} disabled={!online || busy}
        localNode={node} peerNode={peerNode ?? null} defaults={link?.middleware} />
      <SharedLinkFields {...fields} />
      {replacing && ready && <div key={scope.pair + "-" + mismatch} className="stack wideField">
        <p className="formNotice dangerText">
          将替换 {[localConfig && `${node.name} / ${localConfig.name}`, remoteConfig && `${peerNode?.name} / ${remoteConfig.name}`].filter(Boolean).join("、")}。
          提交后，主控会移除所选记录与监测历史，用新密钥部署双方。节点上的旧配置可能被替换或移除，请先备份。
        </p>
        {!!(localConfig?.dns?.length || remoteConfig?.dns?.length) &&
          <p className="formNotice">旧接口设置了 DNS，新建受管连接不会继承这些 DNS 条目。</p>}
        {localConfig && remoteConfig && (localConfig.mtu !== remoteConfig.mtu || localConfig.table_name !== remoteConfig.table_name
          || localPeer.data?.persistent_keepalive !== remotePeer.data?.persistent_keepalive) &&
          <p className="formNotice">双方原有的链路参数不同。新连接将共用表单中的 MTU、路由表和保活间隔，请核对后提交。</p>}
        {mismatch && <label className="checkField dangerCheck">
          <input name="force_endpoint_mismatch" type="checkbox" required disabled={busy} />
          <span>原入口地址缺失或与对方登记的地址不符。我已核对双方节点，仍要强制替换。</span>
        </label>}
        <label className="checkField dangerCheck">
          <input name="replace_confirmed" type="checkbox" required disabled={busy} />
          <span>我已核对所选配置，同意删除旧接口配置和监测记录。</span>
        </label>
      </div>}
      <button type="submit" disabled={!ready || busy}>
        {link ? <Check size={16} /> : <GitBranch size={16} />}
        {busy ? "提交中…" : link ? "保存并下发双方配置" : replacing ? "确认替换并启动双方连接" : "创建并启动双方连接"}
      </button>
    </form>
  );
}
