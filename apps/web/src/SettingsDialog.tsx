import { useEffect, useState, type FormEvent } from "react";
import { Check, Settings, Upload, X } from "lucide-react";
import { DialogBackdrop } from "./console/dialogPresence";
import { SiteLogo, type Branding } from "./ConsoleHeader";
import { DialogSwitcher } from "./DialogSwitcher";
import { Field } from "./Fields";
import LookingGlassTokens from "./LookingGlassTokens";
import type { Toast } from "./types";

type Props = {
  branding: Branding;
  username: string;
  controllerUrl: string;
  ready: boolean;
  error: string;
  retry: () => void;
  saving: boolean;
  updatingToken: boolean;
  save: (event: FormEvent<HTMLFormElement>) => void;
  submitToken: (request: () => Promise<void>) => void;
  notify: (type: Toast["type"], message: string) => void;
  close: () => void;
};

function LogoPicker({ logo, disabled }: { logo: string; disabled: boolean }) {
  const [image, setImage] = useState<{ url: string; name: string } | null>(null);
  useEffect(() => () => { if (image) URL.revokeObjectURL(image.url); }, [image]);
  return (
    <div className="logoUploadField">
      <SiteLogo logo={image?.url || logo} />
      <label>
        <Upload size={15} /><span>{image?.name || "选择图片"}</span>
        <input name="site_logo_file" disabled={disabled} aria-label="选择站点图标" type="file" accept="image/png,image/jpeg,image/webp"
          onChange={(event) => {
            const file = event.currentTarget.files?.[0];
            setImage(file ? { url: URL.createObjectURL(file), name: file.name } : null);
          }} />
      </label>
      {image && <button className="toolButton" disabled={disabled} type="button" aria-label="取消更换图标" onClick={(event) => {
        const file = event.currentTarget.form?.elements.namedItem("site_logo_file");
        if (file instanceof HTMLInputElement) file.value = "";
        setImage(null);
      }}><X size={16} /></button>}
    </div>
  );
}

export default function SettingsDialog({ branding, username, controllerUrl, ready, error, retry, saving, updatingToken, save, submitToken, notify, close }: Props) {
  const [page, setPage] = useState<"general" | "tokens">("general");
  return (
    <DialogBackdrop>
      <section className="modalPanel settingsModal" role="dialog" aria-modal="true" aria-labelledby="settings-title">
        <header className="modalHeader">
          <h2 id="settings-title"><Settings size={18} />系统设置</h2>
          <button data-close-dialog aria-label="关闭" type="button" className="iconButton" disabled={saving || updatingToken} onClick={close}>
            <X size={18} />
          </button>
        </header>
        <DialogSwitcher label="设置分类" options={[["general", "站点与账号"], ["tokens", "API 令牌"]]}
          active={page} select={setPage} disabled={saving || updatingToken} />
        <div id="general" hidden={page !== "general"}>
          {ready ? (
            <form className="gridForm" onSubmit={save}>
              <Field label="主控访问地址" hint="用于生成 Agent 安装命令，请填写节点能访问的完整地址。" wide>
                <input name="controller_url" defaultValue={controllerUrl} placeholder="https://link42.example.com" disabled={saving} maxLength={255} required />
              </Field>
              <Field label="站点标题" hint="用于浏览器标题、登录页和顶部栏。">
                <input name="site_title" defaultValue={branding.title} disabled={saving} maxLength={80} required />
              </Field>
              <Field label="站点图标" hint="支持 PNG、JPEG、WebP，最大 3 MiB。">
                <LogoPicker logo={branding.logo} disabled={saving} />
              </Field>
              <Field label="用户名" hint="修改后下次登录生效。">
                <input name="username" autoComplete="username" defaultValue={username} disabled={saving} maxLength={80} required />
              </Field>
              <Field label="新密码" hint="至少 6 个字符，修改后需要重新登录。">
                <input name="new_password" type="password" autoComplete="new-password" disabled={saving} minLength={6} maxLength={255} placeholder="留空保持当前密码" />
              </Field>
              <button type="submit" disabled={saving}><Check size={16} />{saving ? "保存中…" : "保存设置"}</button>
            </form>
          ) : error ? (
            <div className="syncIssue" role="alert">
              <span>站点设置读取失败。{error}</span>
              <button type="button" className="textButton" onClick={retry}>重试</button>
            </div>
          ) : <div role="status" className="empty">正在读取站点设置…</div>}
        </div>
        <LookingGlassTokens active={page === "tokens"} pending={updatingToken} submit={submitToken} notify={notify} />
      </section>
    </DialogBackdrop>
  );
}
