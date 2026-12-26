import { useEffect, useRef, useState } from "react";
import { api, revisionHeaders } from "./api";
import { formatTaskResultForUser, formatUserError } from "./errors";
import { RequestGeneration, StaleRequestError } from "./requestGeneration";
import type { ChangePlan, Toast } from "./types";
import { pollWhileVisible } from "./visiblePolling";

const runningStates = new Set(["confirmed", "dispatching", "running"]);

/** 计划属于当前编辑会话，关闭、另选配置或再次保存时同时作废旧请求。 */
export function useDeploymentPlan(notify: (type: Toast["type"], message: string) => void) {
  const [plan, setPlan] = useState<ChangePlan | null>(null);
  const requests = useRef(new RequestGeneration());
  const activeId = useRef<number | null>(null);
  useEffect(() => () => requests.current.invalidate(), []);

  function clearPlan() {
    requests.current.invalidate();
    activeId.current = null;
    setPlan(null);
  }

  async function requestPlan(path: string, confirmId?: number, revision?: string | null) {
    if (confirmId !== undefined && activeId.current !== confirmId) throw new StaleRequestError();
    if (confirmId === undefined) clearPlan();
    return requests.current.run(async (assertCurrent) => {
      const updated = await api<ChangePlan>(path, { method: "POST", headers: revisionHeaders(revision) });
      assertCurrent();
      activeId.current = updated.id;
      setPlan(updated);
      return updated;
    });
  }

  useEffect(() => {
    if (!plan || !runningStates.has(plan.status)) return;
    const id = plan.id;
    const assertCurrent = requests.current.capture();
    let cancelled = false;
    let inFlight = false;
    let failed = false;
    const stop = pollWhileVisible(async () => {
      if (cancelled || inFlight || activeId.current !== id) return;
      inFlight = true;
      try {
        const updated = await api<ChangePlan>(`/api/change-plans/${id}`);
        if (cancelled || activeId.current !== id) return;
        assertCurrent();
        failed = false;
        setPlan(updated);
        if (!runningStates.has(updated.status)) {
          stop();
          if (updated.status === "succeeded") notify("success", "Agent 已完成部署任务。");
          else notify("error", formatTaskResultForUser(updated.task_result, "Agent 任务执行失败"));
        }
      } catch (error) {
        if (!failed && !cancelled && activeId.current === id && !(error instanceof StaleRequestError)) {
          failed = true;
          notify("error", formatUserError(error));
        }
      } finally {
        inFlight = false;
      }
    }, 2000);
    return () => {
      cancelled = true;
      stop();
    };
  }, [plan?.id, plan?.status, notify]);

  return { plan, clearPlan, requestPlan, deploying: Boolean(plan && runningStates.has(plan.status)) };
}
