import { useEffect, useRef, useState, type FormEvent } from "react";
import { Copy, KeyRound, Plus, RefreshCw, Trash2, X } from "lucide-react";
import { api } from "./api";
import { formatDateTime, localDateTimeToIso } from "./dateTime";
import { formatUserError } from "./errors";
import { Field } from "./Fields";
import { lookingGlassTokenFormRule } from "./formRules";
import { validateForm } from "./formValidation";
import { RequestGeneration } from "./requestGeneration";
import type { LookingGlassApiToken, LookingGlassApiTokenCreateResult, LookingGlassApiTokenList, Toast } from "./types";

const path = "/api/integrations/looking-glass/tokens";
const scopes = ["looking_glass.nodes.read", "looking_glass.bird.route"];
const actions = {
  rotate: { title: "轮换", message: "旧令牌会立即失效，请及时更新调用方。" },
  revoke: { title: "吊销", message: "调用方将无法再使用此令牌，历史查询记录会保留。" },
  delete: { title: "删除", message: "令牌会立即失效，同时清理相关查询记录。此操作无法撤销。" },
};
type Action = keyof typeof actions;

type Props = {
  active: boolean;
  pending: boolean;
  submit: (request: () => Promise<void>) => void;
  notify: (type: Toast["type"], message: string) => void;
};

export default function LookingGlassTokens({ active, pending, submit, notify }: Props) {
  const [tokens, setTokens] = useState<LookingGlassApiToken[]>([]);
  const [revealed, setRevealed] = useState<LookingGlassApiTokenCreateResult | null>(null);
  const [confirm, setConfirm] = useState<{ token: LookingGlassApiToken; action: Action } | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const reads = useRef(new RequestGeneration());
  const secret = useRef<HTMLDivElement>(null);

  async function refresh() {
    setError("");
    setLoading(true);
    try {
      const result = await reads.current.latest(() => api<LookingGlassApiTokenList>(path));
      if (!result) return;
      setTokens(result.items);
      setLoading(false);
    } catch (failure) {
      setLoading(false);
      setError(formatUserError(failure));
    }
  }

  useEffect(() => {
    if (active) void refresh();
    else setConfirm(null);
    return () => reads.current.invalidate();
  }, [active]);
  useEffect(() => {
    if (revealed) secret.current?.scrollIntoView({ block: "nearest" });
  }, [revealed]);

  function create(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    submit(async () => {
      const values = validateForm(form, lookingGlassTokenFormRule);
      const result = await api<LookingGlassApiTokenCreateResult>(path, {
        method: "POST",
        body: JSON.stringify({
          name: String(values.get("lg_name") || "").trim(), scopes,
          expires_at: localDateTimeToIso(values.get("lg_expires_at")),
        }),
      });
      setRevealed(result);
      form.reset();
      notify("success", "API 令牌已生成，请复制保存。");
      void refresh();
    });
  }

  async function apply() {
    if (!confirm) return;
    const { token, action } = confirm;
    const url = `${path}/${token.id}`;
    if (action === "rotate") {
      setRevealed(await api<LookingGlassApiTokenCreateResult>(url + "/rotate", { method: "POST" }));
    } else {
      if (action === "delete") await api(url, { method: "DELETE" });
      else await api(url + "/revoke", { method: "POST" });
      if (revealed?.id === token.id) setRevealed(null);
    }
    setConfirm(null);
    notify("success", `已${actions[action].title} API 令牌。`);
    void refresh();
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
          <p className="muted">供独立的 Looking Glass 服务查询节点和 BIRD 路由。明文仅在创建或轮换后显示一次。</p>
        </div>
        <button type="button" className="secondary" disabled={loading || pending || !!confirm} onClick={() => void refresh()}>
          <RefreshCw size={16} className={loading ? "spinning" : ""} />刷新
        </button>
      </div>
      {revealed && (
        <div className="tokenReveal" ref={secret}>
          <div><strong>{revealed.name}</strong><small>请立即复制保存，关闭设置后无法再次查看。</small></div>
          <div className="tokenBox">{revealed.token}</div>
          <button type="button" className="secondary" onClick={() => void copy()}><Copy size={16} />复制令牌</button>
        </div>
      )}
      <form className="tokenCreateGrid" onSubmit={create}>
        <Field label="令牌名称" hint="用于识别调用方。">
          <input name="lg_name" placeholder="public-looking-glass" required />
        </Field>
        <Field label="过期时间" hint="留空表示长期有效。">
          <input name="lg_expires_at" type="datetime-local" />
        </Field>
        <button type="submit" disabled={pending || !!confirm}><Plus size={16} />生成令牌</button>
      </form>
      {error && <div className="syncIssue" role="alert">令牌列表刷新失败。{error}</div>}
      <div className="tokenList" aria-busy={loading}>
        {!error && !tokens.length && <div className="empty">{loading ? "正在读取令牌…" : "尚未创建 API 令牌。"}</div>}
        {tokens.map((token) => {
          const enabled = token.enabled && !token.revoked_at;
          return (
            <div key={token.id} className={`tokenListItem${enabled ? "" : " disabledToken"}`}>
              <div className="tokenMeta">
                <strong>{token.name}</strong>
                <span>{token.token_prefix}…{token.token_hint}</span>
                <small>{enabled ? "已启用" : "已停用"} · 全部节点 · {token.scopes.length} 项权限</small>
                <small>最后使用 {formatDateTime(token.last_used_at)}{token.last_used_ip && ` · ${token.last_used_ip}`}</small>
                <small>{token.expires_at ? `到期时间 ${formatDateTime(token.expires_at)}` : "长期有效"}</small>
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
                  <button type="button" className="secondary" disabled={pending || !!confirm} onClick={() => setConfirm({ token, action: "rotate" })}>
                    <RefreshCw size={15} />轮换
                  </button>
                  <button type="button" className="secondary" disabled={pending || !!confirm || !enabled} onClick={() => setConfirm({ token, action: "revoke" })}>
                    <X size={15} />吊销
                  </button>
                  <button type="button" className="danger" disabled={pending || !!confirm} onClick={() => setConfirm({ token, action: "delete" })}>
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
