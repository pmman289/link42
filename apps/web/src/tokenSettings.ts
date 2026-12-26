import { localDateTimeToIso, parseApiDate } from "./dateTime";
import type { LookingGlassApiToken } from "./types";

export const tokenScopes = [
  { value: "looking_glass.nodes.read", label: "读取节点列表与详情" },
  { value: "looking_glass.bird.route", label: "发起 BIRD、ping、traceroute 查询并读取结果" },
] as const;

type StatusFields = Pick<LookingGlassApiToken, "enabled" | "expires_at" | "revoked_at">;
type TokenFields = StatusFields & Pick<LookingGlassApiToken, "scopes" | "name">;

/** 旧版主控返回无偏移的 UTC。只在展示层转换为浏览器本地时间。 */
export function expiryInput(value: string | null) {
  if (!value) return "";
  const date = parseApiDate(value);
  if (Number.isNaN(date.getTime())) return "";
  const local = new Date(date.getTime() - date.getTimezoneOffset() * 60000);
  return local.toISOString().slice(0, 16);
}

export function tokenStatus(token: StatusFields, now = Date.now()) {
  const until = token.expires_at ? parseApiDate(token.expires_at).getTime() : Infinity;
  const expired = until <= now;
  const invalid = Number.isNaN(until);
  const label = token.revoked_at ? "已吊销" : invalid ? "过期时间无效" : expired ? "已过期" : token.enabled ? "已启用" : "已停用";
  return { label, expired, invalid, active: token.enabled && !token.revoked_at && !expired && !invalid };
}

/** 表单只显示到分钟。未改变期限时省略该字段，保留后端的时区和秒级精度。 */
export function tokenSettings(values: FormData, initial?: TokenFields, now = Date.now()) {
  const name = String(values.get("lg_name") ?? "").trim();
  const selected = values.getAll("lg_scopes");
  const scopes = tokenScopes.map(({ value }) => value).filter((item) => selected.includes(item));
  if (!name || name.length > 120) throw new Error("令牌名称需填写 1 至 120 个字符。");
  if (!scopes.length || scopes.length !== selected.length) throw new Error("请至少选择一项有效权限。");
  const expiry = String(values.get("lg_expires_at") ?? "").trim();
  const changedExpiry = !initial || expiryInput(initial.expires_at) !== expiry;
  const expiresAt = changedExpiry ? localDateTimeToIso(expiry) : null;
  if (expiresAt && (expiryInput(expiresAt) !== expiry || Date.parse(expiresAt) <= now)) {
    throw new Error("请选择有效的本地过期时间，且须晚于当前时间。");
  }
  const enabled = values.has("lg_enabled");
  const sameScopes = initial && initial.scopes.length === scopes.length && scopes.every((item) => initial.scopes.includes(item));
  return {
    ...(name !== initial?.name && { name }),
    ...(!sameScopes && { scopes }),
    ...(changedExpiry && { expires_at: expiresAt }),
    ...(initial && !initial.revoked_at && initial.enabled !== enabled && { enabled }),
  };
}
