/** “未知”不表示设备已停止。双端操作必须考虑另一个节点的状态。 */
export function connectionState(statuses: readonly string[]) {
  return {
    running: statuses.length > 0 && statuses.every((value) => value === "running"),
    stopped: statuses.length > 0 && statuses.every((value) => value === "stopped"),
    busy: statuses.some((value) => ["starting", "stopping", "changing"].includes(value)),
  };
}
