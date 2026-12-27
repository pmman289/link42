import { useState } from "react";
import { api } from "../api";
import type { OpenDialog } from "../console/dialogs";
import { useNetwork } from "../console/useNetwork";
import { useNotify, useOperations } from "../console/useOperations";
import { formatTaskResultForUser } from "../errors";
import { isNodeSelectable } from "../networkOverview";
import { importScanUnavailableMessage, nodeServiceManager, nodeSupportsWgQuickImport, nodeSystemLabel } from "../nodePlatform";
import NodeWorkspace from "../NodeWorkspace";
import { monitorTarget } from "../monitorTarget";
import { pollAgentTask } from "../pollAgentTask";
import type { ConfigItem, NodeItem, TaskRequestResult } from "../types";

type Props = { node: NodeItem; open: OpenDialog; back: () => void; retry: () => void };

/** 一次节点访问拥有自己的扫描任务。离开节点后不再轮询，也不能从旧响应打开配置。 */
export default function NodeWorkspacePanel({ node, open, back, retry }: Props) {
  const { nodes, candidates, plugins, connections, saveConfig } = useNetwork();
  const notify = useNotify();
  const { run, pending, lifetime } = useOperations<"scan" | "import">();
  const [expanded, setExpanded] = useState(false);
  const [importing, setImporting] = useState<number>();
  const base = `/api/nodes/${node.id}/wireguard`;

  async function scan() {
    const current = lifetime.capture();
    const result = await api<TaskRequestResult>(base + "/import-scan", { method: "POST" });
    current();
    setExpanded(true);
    if (result.task_id) {
      notify("info", result.status === "pending" ? "扫描任务已创建，等待 Agent 执行。" : "正在等待已有的扫描任务。");
      const task = await pollAgentTask(result.task_id, current, { attempts: 30, intervalMs: 1000 });
      if (!task) {
        notify("info", "扫描任务仍在执行，请稍后刷新查看。");
        return;
      }
      if (task.status !== "succeeded") {
        notify("error", formatTaskResultForUser(task.result, task.status === "cancelled" ? "扫描已取消" : "扫描失败"));
        return;
      }
      if (task.result?.partial === true) {
        notify("info", "只读到了部分文件，已保留其他候选。请检查节点文件后重试。");
      } else notify("success", "扫描完成，已请求最新的 wg-quick 候选。");
    }
    await candidates.refresh(true);
  }

  async function importCandidate(candidateId: number) {
    const current = lifetime.capture();
    const config = await api<ConfigItem>(base + "/import", {
      method: "POST", body: JSON.stringify({ candidate_id: candidateId }),
    });
    current();
    saveConfig(config);
    void candidates.refresh(true);
    notify("success", `已导入 ${config.name}，当前仍为观察记录。`);
    // 沿用导入时的弹窗入口。期间若已打开其他表单，仅刷新数据并通知。
    open({ kind: "wireguard", nodeId: node.id, configId: config.id });
  }

  const supportsImport = nodeSupportsWgQuickImport(node);
  return (
    <>
      <NodeWorkspace node={node} system={nodeSystemLabel(node)}
        connections={connections.data ?? []} loading={!connections.data} readError={connections.error} retry={retry}
        allowManaged={nodes.some((item) => item.id !== node.id && isNodeSelectable(item))}
        pluginCount={plugins.data?.filter((plugin) => plugin.available).length ?? 0}
        canOpenPlugins={!!plugins.data?.length} pluginError={plugins.error} loadingPlugins={plugins.loading}
        onPlugins={() => open({ kind: "plugins" })} onBack={back} onEdit={() => open({ kind: "editNode", nodeId: node.id })}
        onManual={() => open({ kind: "newConnection", mode: "manual" })}
        onManaged={() => open({ kind: "newConnection", mode: "managed" })}
        candidates={candidates.data ?? []} expanded={expanded} toggleCandidates={() => setExpanded(!expanded)}
        scanning={pending("scan")} onScan={() => void run("scan", scan)}
        importMessage={supportsImport ? "" : importScanUnavailableMessage(node, isNodeSelectable(node))}
        importBusy={pending("import")} pending={(candidate) => candidate.id === importing}
        onImport={(candidate) => void run("import", async () => {
          setImporting(candidate.id);
          try {
            await importCandidate(candidate.id);
          } finally {
            setImporting(undefined);
          }
        })}
        onConfigure={(item, endpoint) => open(item.protocol_type === "wireguard"
          ? { kind: "wireguard", nodeId: node.id, configId: endpoint?.id ?? item.id }
          : { kind: "gre", nodeId: node.id, ref: item.connection_ref })}
        onMonitor={(item, endpoint) => open({ kind: "monitor", target: monitorTarget(
          item.protocol_type, endpoint?.id ?? item.id, node.id, node.name, endpoint?.interface_name || item.name, item,
          nodeServiceManager(node),
        ) })} />
      {candidates.error && <div className="syncIssue" role="alert">
        <span>导入候选读取失败。{candidates.error}</span>
        <button type="button" className="textButton" disabled={candidates.loading} onClick={() => void candidates.refresh(true)}>重新读取候选</button>
      </div>}
      {supportsImport && expanded && !pending("scan") && candidates.data?.length === 0 && !candidates.error &&
        <div className="empty" role="status">未发现可导入的 wg-quick 配置。</div>}
    </>
  );
}
