import { useEffect, useMemo, useState } from "react";
import { api, revisionHeaders } from "../api";
import { useNetwork } from "../console/useNetwork";
import { useNotify, useOperations } from "../console/useOperations";
import { formatTaskResultForUser, translateApiDetail } from "../errors";
import { mimicPluginStatus } from "../nodePlatform";
import NodeSettingsDialog from "../NodeSettingsDialog";
import { pollAgentTask } from "../pollAgentTask";
import { RequestGeneration } from "../requestGeneration";
import type { AgentUpgradePlan, NodeItem, TaskRequestResult } from "../types";

type Props = { node: NodeItem; controllerUrl: string; close: () => void; removed: () => void };

export default function NodeEditor({ node, controllerUrl, close, removed }: Props) {
  const { directory, saveNode } = useNetwork();
  const notify = useNotify();
  const { pending, run, lifetime } = useOperations(true);
  const [plan, setPlan] = useState<AgentUpgradePlan | null>(null);
  const [revision, setRevision] = useState(node.revision);
  const plans = useMemo(() => new RequestGeneration(), []);
  const base = "/api/nodes/" + node.id;
  useEffect(() => () => plans.invalidate(), [plans]);

  async function refreshPlan() {
    const next = await plans.latest(() => api<AgentUpgradePlan>(base + "/agent/upgrade-plan"));
    if (next) setPlan(next);
  }

  async function remove(retirement?: { name: string; revision: string }) {
    const current = lifetime.capture();
    if (retirement) await api(base + "/retirement", { method: "POST", body: JSON.stringify(retirement) });
    else await api(base, { method: "DELETE", headers: revisionHeaders(revision) });
    current();
    removed();
    notify("success", retirement ? "离线节点已退役，原 Agent 令牌已失效。" : "节点已删除。");
  }

  async function copyCommand() {
    if (!plan?.manual_command) throw new Error("当前没有可用的手动升级命令");
    try {
      await navigator.clipboard.writeText(plan.manual_command);
      notify("success", "Agent 升级命令已复制。");
    } catch {
      notify("info", "浏览器无法写入剪贴板，请手动复制升级命令。");
    }
  }

  async function request(action: "Agent 升级" | "mimic 安装") {
    const current = lifetime.capture();
    const upgrade = action === "Agent 升级";
    if (node.status !== "online") throw new Error("节点已离线，请待节点重新上线后操作。");
    if (upgrade && plan?.upgrade_mode !== "self_upgrade") throw new Error(plan?.reason || "当前节点不能一键升级");
    const mimic = mimicPluginStatus(node);
    if (!upgrade && !mimic.installable) throw new Error(mimic.detail);
    const result = await api<TaskRequestResult>(base + (upgrade ? "/agent/upgrade" : "/middleware/mimic/install"), {
      headers: revisionHeaders(revision),
      method: "POST", body: upgrade ? JSON.stringify({ target_version: plan?.target_version, force: false }) : undefined,
    });
    current();
    notify("success", translateApiDetail(result.message));
    if (result.task_id) {
      const task = await pollAgentTask(result.task_id, current);
      if (!task) notify("info", `${action}任务仍在进行，请稍后刷新节点状态。`);
      else if (task.status !== "succeeded") {
        notify("error", formatTaskResultForUser(task.result, action + (task.status === "cancelled" ? "已取消" : "失败")));
      } else if (upgrade) notify("success", "Agent 升级已暂存，等待服务重启后上报新版本。");
      else if (task.result?.reboot_required) notify("info", "mimic 已安装，重启节点进入新内核后生效。");
      else notify("success", "mimic 安装任务完成，等待 Agent 心跳刷新能力。");
    }
    void directory.refresh(true);
    if (upgrade) await refreshPlan();
  }

  return <NodeSettingsDialog node={node} controllerUrl={controllerUrl} plan={plan} refreshPlan={refreshPlan}
    copyCommand={copyCommand} upgrade={() => request("Agent 升级")} installMimic={() => request("mimic 安装")}
    pending={pending} run={(key, callback) => void run(key, callback)} revision={revision}
    saved={(updated) => { setRevision(updated.revision); saveNode(updated); }} remove={remove}
    notify={notify} close={close} />;
}
