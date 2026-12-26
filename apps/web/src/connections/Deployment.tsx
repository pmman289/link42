import { Check, GitBranch, Upload } from "lucide-react";
import { formatTaskResultForUser } from "../errors";
import { workflowStatusLabel } from "../nodePlatform";
import PlanDiff from "../PlanDiff";
import type { ChangePlan } from "../types";

// 把部署计划标题转换成中文展示。
function formatPlanTitle(title: string): string {
  const applyMatch = title.match(/^Apply WireGuard interface (.+)$/);
  if (applyMatch) return `部署 WireGuard 配置 ${applyMatch[1]}`;
  const takeOverMatch = title.match(/^Take over WireGuard interface (.+)$/);
  if (takeOverMatch) return `接管 WireGuard 配置 ${takeOverMatch[1]}`;
  return title;
}

// 把部署计划摘要转换成中文展示。
function formatPlanSummary(summary: string): string {
  const deployMatch = summary.match(/^Deploy WireGuard config for node (\d+) interface (.+)$/);
  if (deployMatch) return `向节点 ${deployMatch[1]} 下发 ${deployMatch[2]} 的 WireGuard 配置`;
  const useExistingMatch = summary.match(/^Use existing wg-quick config for node (\d+) interface (.+)$/);
  if (useExistingMatch) return `使用节点 ${useExistingMatch[1]} 上现有的 ${useExistingMatch[2]} wg-quick 配置作为接管结果`;
  const replaceMatch = summary.match(/^Back up and replace imported config for node (\d+) interface (.+)$/);
  if (replaceMatch) return `备份并替换节点 ${replaceMatch[1]} 上的导入配置 ${replaceMatch[2]}`;
  return summary;
}

type Props = {
  plan: ChangePlan | null;
  importing: boolean;
  disabled: boolean;
  generating: boolean;
  confirming: boolean;
  generate: () => void;
  confirm: () => void;
  replace: () => void;
};

export function Deployment({ plan, importing, disabled, generating, confirming, generate, confirm, replace }: Props) {
  const changes = !!plan?.diff.trim();
  return (
    <>
      <div className="actionRow">
        {importing ? <>
          <button type="button" className="secondary" disabled={disabled} onClick={generate}>
            <Upload size={16} />{generating ? "接管中" : "接管导入配置"}
          </button>
          <button type="button" className="secondary" disabled={disabled} onClick={replace}>
            <GitBranch size={16} />导入为受管连接
          </button>
        </> : (
          <button type="button" disabled={disabled} onClick={generate}>
            <GitBranch size={16} />{generating ? "生成中" : "生成部署计划"}
          </button>
        )}
      </div>
      {plan && <div className="plan">
        <h3>{formatPlanTitle(plan.title)}</h3>
        <p>{formatPlanSummary(plan.summary)}</p>
        <p className="muted">计划状态 {workflowStatusLabel(plan.status)}
          {plan.task_status ? ` / 任务 ${workflowStatusLabel(plan.task_status)}` : ""}
        </p>
        <PlanDiff diff={plan.diff} />
        {plan.task_result && (plan.status === "failed" || plan.task_status === "failed") && (
          <pre>{formatTaskResultForUser(plan.task_result, "部署任务执行失败")}</pre>
        )}
        <button type="button" disabled={disabled || plan.status !== "draft" || !changes} onClick={confirm}>
          <Check size={16} />{confirming ? "执行中" : "确认执行"}
        </button>
      </div>}
    </>
  );
}
