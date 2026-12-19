import { api } from "./api";
import type { AgentTaskStatus } from "./types";

type PollOptions = {
  attempts?: number;
  intervalMs?: number;
  immediate?: boolean;
};

/** 只轮询任务本身。完成后由调用方刷新相关资源，过期弹窗不再读取或展示结果。 */
export async function pollAgentTask(
  taskId: number,
  assertCurrent: () => void,
  { attempts = 90, intervalMs = 2000, immediate = false }: PollOptions = {},
): Promise<AgentTaskStatus | null> {
  for (let attempt = 0; attempt < attempts; attempt += 1) {
    assertCurrent();
    if (attempt > 0 || !immediate) {
      await new Promise((resolve) => setTimeout(resolve, intervalMs));
      assertCurrent();
    }
    const task = await api<AgentTaskStatus>(`/api/tasks/${taskId}`).finally(assertCurrent);
    if (["succeeded", "failed", "cancelled"].includes(task.status)) return task;
  }
  return null;
}
