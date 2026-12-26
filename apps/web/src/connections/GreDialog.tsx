import { useEffect, useState } from "react";
import { Network, RefreshCw } from "lucide-react";
import { api } from "../api";
import ConfigNavigation from "../ConfigNavigation";
import { connectionState } from "../connectionState";
import { ConfirmDialog, Modal } from "../console/Modal";
import { useNetwork } from "../console/useNetwork";
import { useNotify, useOperations } from "../console/useOperations";
import { connectionEndpointByRole, isNodeSelectable, statusLabel } from "../networkOverview";
import type { ConnectionItem } from "../types";
import { GreForm } from "./GreForm";

type Props = { item: ConnectionItem; close: () => void };
const actions = { start: "启动", stop: "断开", "refresh-status": "刷新状态" };

export default function GreDialog({ item, close }: Props) {
  const { nodes, connections, graph, saveGre, refreshLinks } = useNetwork();
  const [confirm, setConfirm] = useState(false);
  const { run, busy, pending } = useOperations<keyof typeof actions | "save" | "delete">();
  const notify = useNotify();
  const local = connectionEndpointByRole(item, "local");
  const peer = connectionEndpointByRole(item, "peer");
  const node = nodes.find((value) => value.id === local?.node_id);
  const managed = item.endpoints.length > 1;
  const side = managed ? "双方" : "本端";
  const online = item.endpoints.every((end) => nodes.some((entry) => entry.id === end.node_id && isNodeSelectable(entry)));
  const status = connectionState(item.endpoints.map((end) => end.runtime_status));
  const enabled = online && !status.busy && !busy;
  const path = "/api/connections/" + encodeURIComponent(item.connection_ref);
  const [revision, refresh] = useState(0);
  const refreshConnections = connections.refresh;
  const refreshTopology = graph.refresh;

  // 任务下发后快速同步短暂的变更状态。关闭窗口后由常规轮询接管。
  useEffect(() => {
    if (!revision && !status.busy) return;
    const timers = [1000, 2500, 4500, 7000].map((delay) => window.setTimeout(() => {
      if (document.hidden) return;
      void refreshConnections();
      void refreshTopology();
    }, delay));
    return () => timers.forEach((timer) => window.clearTimeout(timer));
  }, [revision, status.busy, refreshConnections, refreshTopology]);

  function action(key: keyof typeof actions) {
    void run(key, async () => {
      const updated = await api<ConnectionItem>(path + "/" + key, { method: "POST" });
      saveGre(updated);
      refresh((value) => value + 1);
      notify("success", `已向${side}提交 GRE ${actions[key]}任务。`);
    });
  }

  async function remove() {
    if (!online || !status.stopped) throw new Error("请先确认连接已停止且相关节点均在线。");
    await api(path, { method: "DELETE" });
    close();
    connections.patch((items) => items.filter((old) => old.connection_ref !== item.connection_ref));
    refreshLinks();
    notify("success", `GRE 连接记录已删除，${side}清理任务已下发。`);
  }

  const names = item.endpoints.map((ep) => (ep.node_name ?? "节点 #" + ep.node_id) + " / " + ep.interface_name);
  const warnings = new Set(item.warnings);
  item.endpoints.forEach((ep) => {
    if (ep.last_error) warnings.add(`${ep.node_name || ep.interface_name}: ${ep.last_error}`);
  });

  return <>
    <Modal className="configPanel" title={<><Network size={18} />GRE 连接配置</>} close={close} busy={busy}
      subtitle={names.join(" ⇄ ") + " · " + statusLabel(item.status)} navigation={<ConfigNavigation />}>
      {!online && <div className="empty">{side}节点在线后才能修改或操作此连接。</div>}
      {!!warnings.size && <div className="empty">{Array.from(warnings, (warning) => <div key={warning}>{warning}</div>)}</div>}
      <section className="modalSection">
        <p className="formNotice">保存后将重新部署并启动{side} GRE。</p>
        {node && local && (!managed || peer)
          ? <GreForm node={node} managed={managed} connection={item} busy={busy || status.busy}
              run={(work) => void run("save", work)} saved={(updated) => {
                saveGre(updated);
                refresh((value) => value + 1);
                notify("success", `GRE 已保存，并已重新下发${side}配置。`);
              }} />
          : <div role="alert" className="syncIssue">连接端点信息不完整，请刷新后重试。</div>}
      </section>
      <section data-jump="连接操作" className="modalSection connectionActions">
        <h3>连接操作</h3>
        <div className="actionRow">
          <button type="button" className="secondary" disabled={!online || busy} onClick={() => action("refresh-status")}>
            <RefreshCw size={15} />刷新状态
          </button>
          <button type="button" className="secondary" disabled={!enabled || status.running} onClick={() => action("start")}>
            {pending("start") || item.status === "starting" ? "启动中" : `启动${side}连接`}
          </button>
          <button type="button" className="secondary" disabled={!enabled || status.stopped} onClick={() => action("stop")}>
            {pending("stop") || item.status === "stopping" ? "断开中" : `断开${side}连接`}
          </button>
          <button type="button" className="danger" disabled={!enabled || !status.stopped} onClick={() => setConfirm(true)}>
            删除 GRE 连接
          </button>
        </div>
      </section>
    </Modal>
    {confirm && <ConfirmDialog title="删除 GRE 连接" subtitle={names.join(" ⇄ ")} close={() => setConfirm(false)}
      label="确认删除" busy={busy} disabled={!enabled || !status.stopped} confirm={() => void run("delete", remove)}>
      <p className="formNotice dangerText">主控将删除连接及监测历史，并向{side}下发 GRE 接口清理任务。此操作无法撤销。</p>
    </ConfirmDialog>}
  </>;
}
