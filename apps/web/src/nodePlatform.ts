import type { NodeItem } from "./types";

// 将节点能力列表转换成便于判断的集合。
function nodeCapabilities(node: NodeItem | null): Set<string> {
  return new Set(node?.agent_capabilities || []);
}

// 从节点平台信息或旧能力标识中推断服务管理器。
export function nodeServiceManager(node: NodeItem | null): string {
  const serviceManager = String(node?.agent_platform?.service_manager || "");
  if (serviceManager) return serviceManager;
  const capabilities = nodeCapabilities(node);
  if (capabilities.has("service:openwrt-uci")) return "openwrt-uci";
  if (capabilities.has("service:systemd")) return "systemd";
  if (capabilities.has("service:openrc")) return "openrc";
  if (capabilities.has("service:direct-wg-quick")) return "direct-wg-quick";
  return "";
}

// 生成节点系统类型的人类可读标签。
export function nodeSystemLabel(node: NodeItem | null): string {
  const labels: Record<string, string> = {
    "openwrt-uci": "OpenWrt / UCI",
    systemd: "Linux / systemd",
    openrc: "Linux / OpenRC",
    "direct-wg-quick": "Linux / wg-quick",
  };
  const serviceManager = nodeServiceManager(node);
  return labels[serviceManager] || serviceManager || "未知服务管理器";
}

// 判断节点是否支持扫描 wg-quick 文件导入候选。
export function nodeSupportsWgQuickImport(node: NodeItem | null): boolean {
  return nodeCapabilities(node).has("wg_quick_import") && nodeServiceManager(node) !== "openwrt-uci";
}

// 根据节点能力和平台信息生成 mimic 安装状态。
export function mimicPluginStatus(node: NodeItem | null): { label: string; detail: string; installable: boolean; installed: boolean; rebootRequired: boolean } {
  const capabilities = nodeCapabilities(node);
  const platform = node?.agent_platform || {};
  const middlewareStatus = String(node?.middleware_install_status || "");
  const rebootRequired = middlewareStatus === "mimic_reboot_required" || platform.mimic_reboot_required === true;
  if (rebootRequired) {
    return {
      label: "需要重启",
      detail: "mimic 已安装，重启节点进入新内核后 DKMS 模块才会生效。",
      installable: false,
      installed: false,
      rebootRequired: true,
    };
  }
  if (!node || node.status !== "online") {
    return { label: "未知", detail: "节点离线，无法判断 mimic 安装状态。", installable: false, installed: false, rebootRequired: false };
  }
  if (capabilities.has("middleware.mimic")) {
    return { label: "已安装", detail: "Agent 已检测到 mimic，可在受管连接中启用。", installable: false, installed: true, rebootRequired: false };
  }
  if (capabilities.has("middleware.install.mimic")) {
    return { label: "可安装", detail: "将从 hack3ric/mimic 官方 GitHub 最新发布版本下载。", installable: true, installed: false, rebootRequired: false };
  }
  return { label: "不支持", detail: "需要非 OpenWrt、systemd、Linux kernel > 6.1、Debian/Ubuntu 且 Agent 支持安装器。", installable: false, installed: false, rebootRequired: false };
}

// 生成导入扫描不可用时显示的提示。
export function importScanUnavailableMessage(node: NodeItem | null, online: boolean): string {
  if (!online) {
    return "Agent 在线并上报能力后显示导入扫描。";
  }
  if (nodeServiceManager(node) === "openwrt-uci") {
    return "OpenWrt/UCI 节点不支持 wg-quick 文件导入。";
  }
  if (!node?.agent_capabilities?.length) {
    return "Agent 上报能力后显示可用的导入方式。";
  }
  return "当前节点未上报 wg-quick 文件导入能力。";
}

// 把计划和任务状态转换成界面标签。
export function workflowStatusLabel(status: string | null | undefined): string {
  if (!status) return "未知";
  const labels: Record<string, string> = {
    draft: "待确认",
    confirmed: "已确认",
    dispatching: "下发中",
    pending: "等待执行",
    running: "执行中",
    succeeded: "已完成",
    failed: "失败",
    cancelled: "已取消",
    staged: "已暂存",
    restarting: "重启中",
    healthy: "正常",
    rolled_back: "已回滚",
  };
  return labels[status] || status;
}
