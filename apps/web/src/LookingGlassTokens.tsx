import { useEffect, useRef, useState, type FormEvent } from "react";
import { Check, Copy, KeyRound, Pencil, Plus, RefreshCw, Trash2, X } from "lucide-react";
import { api, revisionHeaders } from "./api";
import { useDialogClosing } from "./console/dialogPresence";
import { useResource } from "./console/useResource";
import { formatDateTime, parseApiDate } from "./dateTime";
import { Field } from "./Fields";
import { lookingGlassTokenFormRule } from "./formRules";
import { prepareForm } from "./formValidation";
import { expiryInput, tokenScopes, tokenSettings, tokenStatus } from "./tokenSettings";
import type { LookingGlassApiToken, LookingGlassApiTokenCreateResult, LookingGlassApiTokenList, Notify } from "./types";

const path = "/api/integrations/looking-glass/tokens";
const actions = {
  rotate: { title: "轮换", message: "旧令牌会立即失效。新令牌会自动启用，沿用当前权限和过期时间，请及时更新调用方。" },
  revoke: { title: "吊销", message: "调用方将无法再使用此令牌，历史查询记录会保留。" },
  delete: { title: "删除", message: "令牌会立即失效，同时清理相关查询记录。此操作无法撤销。" },
};
type Action = keyof typeof actions;
type Token = LookingGlassApiToken;
type Secret = Pick<LookingGlassApiTokenCreateResult, "id" | "name" | "token">;
type Props = {
  active: boolean;
  pending: boolean;
  submit: (request: () => Promise<void>) => void;
  notify: Notify;
};

// 列表常驻时在最近的有效期边界刷新状态，无需反复读取令牌列表。
function useExpiryClock(items: Token[] | undefined) {
  const [now, update] = useState(Date.now);
  useEffect(() => {
    if (!items) return;
    const next = Math.min(...items.map((item) => item.expires_at ? parseApiDate(item.expires_at).getTime() : Infinity)
      .filter((time) => time > now));
    if (!Number.isFinite(next)) return;
    const timer = window.setTimeout(() => update(Date.now()), Math.min(86400000, Math.max(1, next - Date.now())));
    return () => window.clearTimeout(timer);
  }, [items, now]);
  return Math.max(now, Date.now());
}

type EditorProps = {
  token?: Token;
  busy: boolean;
  cancel: () => void;
  save: (event: FormEvent<HTMLFormElement>) => void;
};

function TokenEditor({ token, busy, save, cancel }: EditorProps) {
  const editor = useRef<HTMLFormElement>(null);
  useEffect(() => {
    if (!token) return;
    editor.current?.scrollIntoView({ block: "nearest" });
    editor.current?.querySelector<HTMLInputElement>("input")?.focus({ preventScroll: true });
  }, [token]);
  return (
    <form className="tokenCreateGrid" ref={editor} onSubmit={save}>
      <Field label="令牌名称" hint="用于识别调用方。">
        <input name="lg_name" placeholder="public-looking-glass" required maxLength={120} disabled={busy} defaultValue={token?.name} />
      </Field>
      <Field label="过期时间" hint="按本地时间填写，留空表示长期有效。">
        <input name="lg_expires_at" type="datetime-local" disabled={busy} defaultValue={expiryInput(token?.expires_at ?? null)}
          onInput={(event) => {
            // WebKit 清空已有日期后可能仍匹配 :invalid，即使 validity.valid 为真。
            // 让浏览器重新计算状态，保留未填完的日期等原生校验错误。
            const field = event.currentTarget;
            if (!field.value && field.validity.valid) field.setCustomValidity("");
          }} />
      </Field>
      <div className="wideField actionRow" role="group" aria-label="令牌权限">
        {tokenScopes.map(({ value, label }, index) => (
          <label key={value} className="checkField">
            <input type="checkbox" name="lg_scopes" value={value} disabled={busy}
              defaultChecked={token ? token.scopes.includes(value) : index === 0} />{label}
          </label>
        ))}
      </div>
      {token && (token.revoked_at
        ? <p className="wideField muted">此令牌已吊销。保存仅更新设置，需轮换才能重新启用。</p>
        : <>
          <label className="wideField checkField">
            <input type="checkbox" name="lg_enabled" defaultChecked={token.enabled} disabled={busy} />启用令牌
          </label>
          {tokenStatus(token).expired && (
            <p className="wideField formNotice">若保留启用，延长或清空过期时间会恢复原令牌的访问权限。</p>
          )}
        </>)}
      <div className="wideField actionRow">
        {token && <button type="button" className="secondary" disabled={busy} onClick={cancel}>取消</button>}
        <button type="submit" disabled={busy}>
          {token ? <><Check size={16} />保存令牌设置</> : <><Plus size={16} />生成令牌</>}
        </button>
      </div>
    </form>
  );
}

export default function LookingGlassTokens({ active, pending, submit, notify }: Props) {
  const closing = useDialogClosing();
  const tokens = useResource<LookingGlassApiTokenList>(active ? path : null);
  const [revealed, setRevealed] = useState<Secret | null>(null);
  const [confirm, setConfirm] = useState<{ token: Token; action: Action } | null>(null);
  const [editing, edit] = useState<Token>();
  const secret = useRef<HTMLDivElement>(null);
  const now = useExpiryClock(tokens.data?.items);
  const locked = pending || !!confirm || !!editing || tokens.loading;

  useEffect(() => {
    if (!active) setConfirm(null);
  }, [active]);
  useEffect(() => {
    if (revealed) secret.current?.scrollIntoView({ block: "nearest" });
  }, [revealed]);

  function accept(updated: Token) {
    tokens.patch(({ items }) => ({
      items: items.some((item) => item.id === updated.id)
        ? items.map((item) => item.id === updated.id ? updated : item)
        : [...items, updated],
    }));
    void tokens.refresh(true);
  }

  function reveal({ token, ...metadata }: LookingGlassApiTokenCreateResult) {
    // 可复制明文只在当前弹窗持有，列表缓存仅保存主控可重复返回的元数据。
    setRevealed({ id: metadata.id, name: metadata.name, token });
    accept(metadata);
  }

  function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const values = prepareForm(form, lookingGlassTokenFormRule, notify);
    if (!values) return;
    submit(async () => {
      const body = JSON.stringify(tokenSettings(values, editing));
      if (editing) {
        const updated = await api<Token>(`${path}/${editing.id}`, { method: "PATCH", body, headers: revisionHeaders(editing.revision) });
        accept(updated);
        if (revealed?.id === updated.id) setRevealed({ ...revealed, name: updated.name });
        edit(undefined);
        notify("success", "API 令牌设置已保存。");
      } else {
        reveal(await api<LookingGlassApiTokenCreateResult>(path, { method: "POST", body }));
        form.reset();
        notify("success", "API 令牌已生成，请复制保存。");
      }
    });
  }

  async function apply() {
    if (!confirm) return;
    const { token, action } = confirm;
    const headers = revisionHeaders(token.revision);
    const url = `${path}/${token.id}`;
    if (action === "rotate") {
      const status = tokenStatus(token);
      if (status.expired || status.invalid) throw new Error("请先编辑令牌并设置有效的过期时间。");
      reveal(await api<LookingGlassApiTokenCreateResult>(url + "/rotate", { method: "POST", headers }));
    } else {
      if (action === "delete") {
        await api(url, { method: "DELETE", headers });
        tokens.patch(({ items }) => ({ items: items.filter((item) => item.id !== token.id) }));
      } else accept(await api<Token>(url + "/revoke", { method: "POST", headers }));
      if (revealed?.id === token.id) setRevealed(null);
    }
    setConfirm(null);
    notify("success", `已${actions[action].title} API 令牌。`);
  }

  async function copy() {
    if (!revealed) return;
    try {
      await navigator.clipboard.writeText(revealed.token);
      notify("success", "API 令牌已复制。");
    } catch {
      notify("error", "无法访问剪贴板，请手动复制令牌。");
    }
  }

  return (
    <section id="tokens" hidden={!active} className="modalSection tokenManager">
      <div className="sectionHeader">
        <div>
          <h3><KeyRound size={17} /> Looking Glass API 令牌</h3>
          <p className="muted">默认只读节点信息。查询权限可向节点提交任务，请按需勾选。所有权限均适用于全部节点。</p>
        </div>
        <button type="button" className="secondary" disabled={locked} onClick={() => void tokens.refresh(true)}>
          <RefreshCw size={16} className={tokens.loading ? "spinning" : ""} />刷新
        </button>
      </div>
      {revealed && (
        <div className="tokenReveal" ref={secret}>
          <div><strong>{revealed.name}</strong><small>请立即复制保存。关闭设置、隐藏或生成新令牌后无法再次查看。</small></div>
          <div className="tokenBox">{closing ? "•".repeat(revealed.token.length) : revealed.token}</div>
          <div className="actionRow">
            <button type="button" className="secondary" onClick={() => void copy()}><Copy size={16} />复制令牌</button>
            <button type="button" className="secondary" onClick={() => setRevealed(null)}>隐藏令牌</button>
          </div>
        </div>
      )}
      <TokenEditor key={editing?.id ?? "new"} token={editing} save={save} cancel={() => edit(undefined)}
        busy={pending || !!confirm || tokens.loading} />
      {tokens.error && <div className="syncIssue" role="alert">令牌列表刷新失败。{tokens.error}</div>}
      <div className="tokenList" aria-busy={tokens.loading}>
        {!tokens.error && !tokens.data?.items.length && <div className="empty">{tokens.loading ? "正在读取令牌…" : "尚未创建 API 令牌。"}</div>}
        {tokens.data?.items.map((token) => {
          const status = tokenStatus(token, now);
          const scopes = token.scopes.map((scope) => tokenScopes.find((item) => item.value === scope)?.label || scope);
          return (
            <div key={token.id} className={`tokenListItem${status.active ? "" : " disabledToken"}`}>
              <div className="tokenMeta">
                <strong>{token.name}</strong>
                <span>{token.token_prefix}…{token.token_hint}</span>
                <small>{status.label} · {scopes.join("、") || "无权限"}</small>
                <small>最后使用 {formatDateTime(token.last_used_at)}{token.last_used_ip && ` · ${token.last_used_ip}`}</small>
                <small>{token.expires_at ? `到期时间 ${formatDateTime(token.expires_at)}` : "长期有效"}</small>
                {(status.expired || status.invalid) && <small>轮换前请先编辑过期时间。</small>}
              </div>
              {confirm?.token.id === token.id ? (
                <div className="tokenActions" role="group" aria-label={`确认${actions[confirm.action].title} ${token.name}`}>
                  <p>{actions[confirm.action].message}</p>
                  <button type="button" className="secondary" disabled={pending} onClick={() => setConfirm(null)}>取消</button>
                  <button type="button" className="danger" disabled={pending} onClick={() => submit(apply)}>
                    确认{actions[confirm.action].title}
                  </button>
                </div>
              ) : (
                <div className="tokenActions">
                  <button type="button" className="secondary" disabled={locked} onClick={() => edit(token)}>
                    <Pencil size={15} />编辑
                  </button>
                  <button type="button" className="secondary" disabled={locked || status.expired || status.invalid}
                    onClick={() => setConfirm({ token, action: "rotate" })}>
                    <RefreshCw size={15} />轮换
                  </button>
                  <button type="button" className="secondary" disabled={locked || !!token.revoked_at}
                    onClick={() => setConfirm({ token, action: "revoke" })}>
                    <X size={15} />吊销
                  </button>
                  <button type="button" className="danger" disabled={locked} onClick={() => setConfirm({ token, action: "delete" })}>
                    <Trash2 size={15} />删除
                  </button>
                </div>
              )}
            </div>
          );
        })}
      </div>
    </section>
  );
}
