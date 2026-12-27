import type { MonitorDialogTarget } from "../types";

export type ConnectionTarget =
  | { kind: "wireguard"; nodeId: number; configId: number }
  | { kind: "gre"; nodeId: number; ref: string };

export type CreateTarget =
  | { kind: "newConnection"; mode: "manual" }
  | { kind: "newConnection"; mode: "managed"; replaceId?: number; nodeId?: number };

export type Dialog =
  | ConnectionTarget
  | CreateTarget
  | { kind: "settings" }
  | { kind: "upgrades" }
  | { kind: "newNode" }
  | { kind: "editNode"; nodeId: number }
  | { kind: "plugins" }
  | { kind: "monitor"; target: MonitorDialogTarget }
  | { kind: "links"; ids: string[] }
  | { kind: "reset" };

/** 只允许替换发起操作时的弹窗。异步回调须沿用发起时的 open。 */
export type OpenDialog = (dialog: Dialog | null) => void;
