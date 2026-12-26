import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { api, ApiError, AUTH_EXPIRED_EVENT, authRequests, DEFAULT_CONTROLLER_URL } from "../api";
import { formatUserError } from "../errors";
import { loginFormRule, settingsFormRule } from "../formRules";
import { prepareForm } from "../formValidation";
import { formText } from "../formValues";
import { StaleRequestError } from "../requestGeneration";
import type { BrandingSettings, ControllerSettings, LoginResult } from "../types";
import { useNotify, useOperations } from "./useOperations";
import { useResource } from "./useResource";

type Session = { state: "checking" | "signedOut" } | { state: "active"; username: string };
const fallback = { site_title: "Link42", site_logo_url: "/logo.png" };

/** 只依赖 HttpOnly Cookie。验证会话后再挂载工作区，注销时卸载所有业务状态与草稿。 */
export function useSession(clearNotices: () => void) {
  const notify = useNotify();
  const { run, pending, reset } = useOperations<"login" | "logout" | "settings">();
  const logoutRequest = useRef<AbortController | null>(null);
  const [session, setSession] = useState<Session>({ state: "checking" });
  const [loginError, setLoginError] = useState("");
  const [username, setUsername] = useState("pmman");
  const active = session.state === "active";
  const settings = useResource<ControllerSettings>(active ? "/api/settings" : null);
  const [brand, setBrand] = useState<BrandingSettings>(fallback);

  const signOut = useCallback((resetRoute = true) => {
    authRequests.invalidate();
    // 轮询可能先于改密或注销返回 401。立即释放登录入口，迟到的注销响应也不能清除新 Cookie。
    reset();
    logoutRequest.current?.abort();
    logoutRequest.current = null;
    clearNotices();
    setLoginError("");
    setSession({ state: "signedOut" });
    if (resetRoute && location.hash) history.replaceState(null, "", location.pathname + location.search);
  }, [clearNotices, reset]);

  useEffect(() => {
    const controller = new AbortController();
    // 初次打开时常见的未登录响应保留链接中的导航目标。
    const expire = () => signOut(false);
    window.addEventListener(AUTH_EXPIRED_EVENT, expire);
    void api<{ authenticated: boolean; username: string | null }>("/api/auth/me", { signal: controller.signal })
      .then((result) => {
        if (result.authenticated && result.username) setSession({ state: "active", username: result.username });
        else expire();
      })
      .catch((error) => {
        if (error instanceof StaleRequestError) return;
        expire();
        if (!(error instanceof ApiError && error.status === 401)) setLoginError(formatUserError(error));
      });
    return () => {
      controller.abort();
      window.removeEventListener(AUTH_EXPIRED_EVENT, expire);
    };
  }, [signOut]);

  useEffect(() => {
    if (session.state !== "signedOut") return;
    const controller = new AbortController();
    void api<BrandingSettings>("/api/branding", { skipAuth: true, signal: controller.signal })
      .then(setBrand)
      .catch((error) => {
        if (!(error instanceof StaleRequestError)) notify("info", "站点信息暂时不可用，已使用默认标识。");
      });
    return () => controller.abort();
  }, [session.state, notify]);

  useEffect(() => {
    if (!settings.data) return;
    setBrand({ site_title: settings.data.site_title, site_logo_url: settings.data.site_logo_url });
    setUsername(settings.data.username);
  }, [settings.data]);

  function login(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = prepareForm(event.currentTarget, loginFormRule, notify);
    if (!form) return;
    void run("login", async () => {
      setLoginError("");
      try {
        const result = await api<LoginResult>("/api/auth/login", {
          method: "POST", skipAuth: true,
          body: JSON.stringify({ username: formText(form, "username"), password: form.get("password") }),
        });
        authRequests.invalidate();
        clearNotices();
        setSession({ state: "active", username: result.username });
      } catch (error) {
        if (!(error instanceof StaleRequestError)) setLoginError(formatUserError(error).replace(/^401:\s*/, ""));
      }
    });
  }

  function logout() {
    void run("logout", async () => {
      logoutRequest.current = new AbortController();
      await api("/api/auth/logout", { method: "POST", signal: logoutRequest.current.signal });
      signOut();
    });
  }

  function saveSettings(event: FormEvent<HTMLFormElement>, close: () => void) {
    event.preventDefault();
    const element = event.currentTarget;
    const form = prepareForm(element, settingsFormRule, notify);
    if (!form) return;
    void run("settings", async () => {
      const newPassword = String(form.get("new_password") ?? "");
      const logo = form.get("site_logo_file");
      const uploadingLogo = logo instanceof File && logo.size > 0;
      if (uploadingLogo) {
        // 图标与账号由两个接口分别提交，一旦保存图标就应更新页面并明确后续失败的范围。
        const result = await api<ControllerSettings>("/api/settings/logo", {
          method: "POST", headers: { "Content-Type": logo.type }, body: logo,
        });
        settings.accept(result);
        const file = element.elements.namedItem("site_logo_file");
        if (file instanceof HTMLInputElement) {
          file.value = "";
          file.dispatchEvent(new Event("change", { bubbles: true }));
        }
      }
      try {
        const data = await api<ControllerSettings>("/api/settings", {
          method: "PATCH",
          body: JSON.stringify({
            controller_url: formText(form, "controller_url"), username: formText(form, "username"),
            site_title: formText(form, "site_title"), new_password: newPassword || undefined,
          }),
        });
        settings.accept(data);
        setUsername(data.username);
        close();
        if (newPassword) {
          signOut();
          notify("success", "账号已更新，请使用新凭据重新登录。");
        } else notify("success", "设置已保存。");
      } catch (error) {
        if (uploadingLogo && !(error instanceof StaleRequestError)) notify("info", "站点图标已保存，请核对其余设置。");
        throw error;
      }
    });
  }

  const site = settings.data ?? brand;
  const branding = { title: site.site_title || fallback.site_title, logo: site.site_logo_url || fallback.site_logo_url };
  useEffect(() => { document.title = branding.title; }, [branding.title]);

  return {
    session, login, logout, loginError, clearError: () => setLoginError(""), pending, branding,
    username: settings.data?.username || (session.state === "active" ? session.username : username),
    controllerUrl: settings.data?.controller_url || DEFAULT_CONTROLLER_URL,
    settings, saveSettings,
  };
}

export type ConsoleSession = ReturnType<typeof useSession>;
