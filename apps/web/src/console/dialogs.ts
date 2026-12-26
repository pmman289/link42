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
  | { kind: "newNode" }
  | { kind: "editNode"; nodeId: number }
  | { kind: "plugins" }
  | { kind: "monitor"; target: MonitorDialogTarget }
  | { kind: "links"; ids: string[] }
  | { kind: "reset" };

export type OpenDialog = (dialog: Dialog | null) => void;
