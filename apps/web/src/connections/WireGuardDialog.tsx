import { useState, type FormEvent } from "react";
import { GitBranch, RefreshCw } from "lucide-react";
import { api, apiWithRevision, revisionHeaders } from "../api";
import ConfigNavigation from "../ConfigNavigation";
import { closeBeforeRemoval, DialogPresence } from "../console/dialogPresence";
import { ConfirmDialog, Modal } from "../console/Modal";
import type { OpenDialog } from "../console/dialogs";
import { useNetwork } from "../console/useNetwork";
import { useNotify, useOperations } from "../console/useOperations";
import { wireGuardConfigFormRule, wireGuardPeerFormRule } from "../formRules";
import { prepareForm } from "../formValidation";
import ManualWireGuardEditor, { useManualEdits } from "../ManualWireGuardEditor";
import { statusLabel } from "../networkOverview";
import type { ConfigItem, ManagedLink, NodeItem, PeerItem } from "../types";
import { useDeploymentPlan } from "../useDeploymentPlan";
import { useWireGuardDetails } from "../useWireGuardDetails";
import { clearSubmittedKey, manualInterfacePayload, manualPeerPayload } from "../wireguardForms";
import { Deployment } from "./Deployment";
import { multiplePeerImport } from "./managedDraft";
import { ManagedForm } from "./ManagedForm";
import { useWireGuardRuntime } from "./useWireGuardRuntime";

type Props = { node: NodeItem; config: ConfigItem; open: OpenDialog };
type Operation = "local" | "peer" | "managed" | "generate" | "confirm" | "sync" | "start" | "stop" | "delete";

export default function WireGuardDialog(props: Props) {
  // 接管后重建编辑器和删除确认。已确认的部署仍属于这份配置，需要继续跟踪结果。
  const deployment = useDeploymentPlan(useNotify());
  return <WireGuardEditor key={String(props.config.managed)} {...props} deployment={deployment} />;
}

function WireGuardEditor({ node, config, open, deployment }: Props & {
  deployment: ReturnType<typeof useDeploymentPlan>;
}) {
  const { configs, candidates, saveConfig, refreshLinks } = useNetwork();
  const notify = useNotify();
  const { run, busy, pending } = useOperations<Operation>();
  const { plan, clearPlan, requestPlan, deploying } = deployment;
  const details = useWireGuardDetails(config);
  const { managedLink, detailsReady, detailsError, revision } = details;
  const { path, localOnline, online, managed, peerNode, peerStatus, status } =
    useWireGuardRuntime(node, config, managedLink);
  const { track, dirty, peerVersion, discardPeer } = useManualEdits();
  const [deleting, setDeleting] = useState<"peer" | "interface" | null>(null);
  const [cleanup, setCleanup] = useState(false);
  const observing = config.source === "imported" && !config.managed;
  const splitRequired = observing && multiplePeerImport(config);
  const runtimePath = managed ? path + "/managed-link" : path;
  const locked = busy || deploying;
  const canOperate = detailsReady && online && !status.busy && !locked;
  const canRemove = observing ? detailsReady && !locked : canOperate && status.stopped;
  const draftOnly = !managed && !observing && config.node_config_owned === false;
  const actionTitle = managed ? "连接操作" : "部署与连接";
  const label = node.name + " / " + details.config.name;
  const close = () => open(null);

  function saveManual(event: FormEvent<HTMLFormElement>, side: "local" | "peer") {
    event.preventDefault();
    const form = event.currentTarget;
    if (!localOnline || !detailsReady || managed || observing || locked) return;
    const local = side === "local";
    const fields = prepareForm(form, local ? wireGuardConfigFormRule : wireGuardPeerFormRule, notify);
    if (!fields) return;
    void run(side, async () => {
      if (local) {
        const updated = await api<ConfigItem>(path, {
          method: "PATCH", headers: revisionHeaders(revision), body: JSON.stringify(manualInterfacePayload(fields, "update")),
        });
        details.accept({ config: updated }, updated.revision);
        saveConfig(updated);
      } else {
        const updated = await apiWithRevision<PeerItem>(path + "/peer", {
          method: "PUT", headers: revisionHeaders(revision), body: JSON.stringify(manualPeerPayload(fields)),
        });
        details.accept({ peer: updated.data }, updated.revision);
        void configs.refresh(true);
        refreshLinks();
      }
      if (!form.isConnected) return;
      clearPlan();
      track(side, form, fields);
      clearSubmittedKey(form, fields, local ? "private_key" : "preshared_key");
      notify("success", local ? "WireGuard 配置已保存。" : "对端已保存。生成并确认部署计划后才会下发到 Agent。");
    });
  }

  function savedLink(link: ManagedLink, next: string | null) {
    details.accept({ managedLink: link, config: link.local_interface }, next);
    saveConfig(link.local_interface);
    notify("success", "受管连接已保存，并已下发双方配置。");
  }

  async function generatePlan() {
    if (!localOnline) return;
    const created = await requestPlan(path + (observing ? "/take-over" : "/plan-apply"), undefined, revision);
    if (observing) void configs.refresh(true);
    if (created.diff.trim()) return;
    if (observing) notify("success", "已接管现有 wg-quick 配置，未重写节点文件。");
    else notify("info", "当前配置与已部署配置一致，无需下发。");
  }

  async function confirmPlan() {
    if (!localOnline || !plan?.diff.trim() || plan.status !== "draft") return;
    await requestPlan(`/api/change-plans/${plan.id}/confirm`, plan.id);
    notify("success", "部署任务已创建，等待 Agent 拉取执行。");
    if (observing) void configs.refresh(true);
  }

  async function syncDeployed() {
    await api(path + "/refresh-deployed", { method: "POST", headers: revisionHeaders(revision) });
    clearPlan();
    void configs.refresh(true);
    notify("success", "已创建同步任务。完成后重新生成部署计划，将使用节点当前配置作为比较基线。");
  }

  function toggle(action: "start" | "stop") {
    if (!canOperate || observing) return;
    void run(action, async () => {
      await api(runtimePath + "/" + action, { method: "POST", headers: revisionHeaders(revision) });
      void configs.refresh(true);
      refreshLinks();
      notify("success", `已创建${managed ? "双方" : ""}${action === "start" ? "启动" : "断开"}任务，等待 Agent 执行。`);
    });
  }

  async function remove() {
    if (!canRemove) throw new Error("请先确认双方已停止且在线。");
    const deleteFiles = cleanup && !observing;
    await api(runtimePath + (deleteFiles ? "?delete_node_config=true" : ""), {
      method: "DELETE", headers: revisionHeaders(revision),
    });
    closeBeforeRemoval(close);
    configs.patch((items) => items.filter((item) => item.id !== config.id));
    void candidates.refresh(true);
    refreshLinks();
    notify("success", (managed ? "双方记录已删除。" : "记录已删除。") +
      (deleteFiles ? "已提交清理请求，可在任务中心查看未完成的节点。" : "节点原始配置文件已保留。"));
  }

  async function removePeer() {
    if (!localOnline || observing || managed || locked || !details.peer) return;
    const updated = await apiWithRevision(path + "/peer", { method: "DELETE", headers: revisionHeaders(revision) });
    clearPlan();
    details.accept({ peer: null }, updated.revision);
    discardPeer();
    setDeleting(null);
    void configs.refresh(true);
    refreshLinks();
    notify("success", "已移除主控保存的对端，节点上的运行配置仍保持原状。");
  }

  return <>
    <Modal title={<><GitBranch size={18} />WireGuard 连接配置</>} className="configPanel" busy={busy} close={close}
      subtitle={<>{label} · {statusLabel(config.runtime_status)}
        {peerStatus && ` ⇄ ${peerNode?.name || "对端"} · ${statusLabel(peerStatus)}`}</>}
      navigation={!observing && detailsReady && <ConfigNavigation />}>
      {!localOnline && <div className="empty">Agent 已离线，当前节点暂不能修改或部署。</div>}
      {managed && localOnline && !online && detailsReady && <div className="empty">对端 Agent 已离线，暂不能执行双端操作。</div>}
      {config.warnings?.length > 0 && <div className="empty">{config.warnings.map((message) => <div key={message}>{message}</div>)}</div>}
      {observing && detailsReady ? (
        <section className="modalSection">
          <h3>导入观察记录</h3>
          <p className="formNotice">{splitRequired ? "请先将多个 Peer 拆分为点对点连接，再重新扫描并导入。"
            : "接管后 Link42 才能管理此接口。已有配置基线时会直接接管，保留原文件。需要改写时会先显示差异，确认后才会备份并替换。"}</p>
        </section>
      ) : !detailsReady || (managed && !managedLink) ? (
        <section className="modalSection" role="status">
          {detailsError ? <>
            <p className="formError">{detailsError}</p>
            <button type="button" className="secondary" onClick={() => void details.refreshDetails()}>重新加载配置</button>
          </> : "正在读取配置详情…"}
        </section>
      ) : managed && managedLink ? (
        <section className="modalSection">
          <ManagedForm node={node} link={managedLink} revision={revision} busy={locked}
            run={(work) => void run("managed", work)} saved={savedLink} />
        </section>
      ) : (
        <ManualWireGuardEditor config={details.config} peer={details.peer} online={localOnline} busy={locked}
          savingLocal={pending("local")} savingPeer={pending("peer")} dirty={dirty} track={track}
          onRemovePeer={() => setDeleting("peer")} peerVersion={peerVersion}
          onSaveLocal={(event) => saveManual(event, "local")} onSavePeer={(event) => saveManual(event, "peer")} />
      )}
      <section data-jump={actionTitle} className="modalSection connectionActions">
        <h3>{actionTitle}</h3>
        {(dirty.local || dirty.peer) && <p role="status" className="editWarning">
          {[dirty.local && "本端接口", dirty.peer && "对端配置"].filter(Boolean).join("、")}有未保存的修改。部署计划只包含已保存的内容。
        </p>}
        {draftOnly && <p className="formNotice">此接口尚未部署。首次部署成功后才能同步或启动节点配置。</p>}
        {!managed && <Deployment plan={plan} importing={observing} disabled={locked || !localOnline || splitRequired || !detailsReady}
          generating={pending("generate")} confirming={pending("confirm")}
          generate={() => void run("generate", generatePlan)} confirm={() => void run("confirm", confirmPlan)}
          replace={() => open({ kind: "newConnection", mode: "managed", replaceId: config.id, nodeId: node.id })} />}
        <div className="actionRow">
          {!managed && !observing && (
            <button type="button" className="secondary" disabled={!canOperate || draftOnly} onClick={() => void run("sync", syncDeployed)}>
              <RefreshCw size={16} />{pending("sync") ? "同步中" : "同步节点配置"}
            </button>
          )}
          {!observing && <>
            <button type="button" className="secondary" disabled={!canOperate || status.running || draftOnly} onClick={() => toggle("start")}>
              {pending("start") || config.runtime_status === "starting" ? "启动中" : managed ? "启动双方连接" : "启动连接"}
            </button>
            <button type="button" className="secondary" disabled={!canOperate || status.stopped} onClick={() => toggle("stop")}>
              {pending("stop") || config.runtime_status === "stopping" ? "断开中" : managed ? "断开双方连接" : "断开连接"}
            </button>
          </>}
          <button type="button" className="danger" disabled={!canRemove} onClick={() => { setCleanup(false); setDeleting("interface"); }}>
            {managed ? "删除双方配置" : observing ? "删除观察记录" : "删除配置"}
          </button>
        </div>
      </section>
    </Modal>
    <DialogPresence>
      {deleting === "peer" ? <ConfirmDialog title="移除对端" subtitle={label} busy={busy} disabled={!localOnline || locked}
        close={() => setDeleting(null)} confirm={() => void run("delete", removePeer)} label="确认移除对端">
        <p className="formNotice dangerText">将从主控移除对端“{details.peer?.name || details.peer?.public_key.slice(0, 12)}”及其预共享密钥。
          节点上的连接和文件保持原状。再次部署前需要先保存新的唯一对端。</p>
        {dirty.peer && <p className="formNotice">本次未保存的对端修改也将清空。</p>}
      </ConfirmDialog> : deleting === "interface" ? <ConfirmDialog title="删除配置" subtitle={label} busy={busy} disabled={!canRemove}
        close={() => setDeleting(null)} confirm={() => void run("delete", remove)}
        label={cleanup && !observing ? "删除记录并清理节点" : "仅删除 Link42 记录"}>
        <p className="formNotice dangerText">
          {managed ? `将删除双方连接记录及监测历史，对端为 ${peerNode?.name || "未知节点"} / ${managedLink?.peer_interface.name || "未知接口"}。`
            : observing ? "将删除这条导入观察记录及监测历史。" : "将删除此接口的记录及监测历史。"}
          {cleanup && !observing ? "将清理已部署或接管的接口与服务，无法撤销。未部署的草稿不会删除节点上的同名文件。"
            : "节点上的配置文件和服务将保留。"}
        </p>
        {!observing && <label className="checkField dangerCheck">
          <input type="checkbox" disabled={busy} checked={cleanup} onChange={(event) => setCleanup(event.currentTarget.checked)} />
          <span>同时删除{managed ? "双方" : ""}节点上的 WireGuard 配置文件和服务</span>
        </label>}
      </ConfirmDialog> : null}
    </DialogPresence>
  </>;
}
