import { useLayoutEffect, useState } from "react";
import { SiteLogo, ToastStack } from "../ConsoleHeader";
import { MotionProvider } from "../Motion";
import LoginScreen from "../LoginScreen";
import { useModalFocus } from "../useModalFocus";
import Dashboard from "./Dashboard";
import { NoticeContext, useNotices } from "./useOperations";
import { useSession } from "./useSession";

const THEME_KEY = "link42.theme";

// 读取本地保存的主题，未设置时跟随系统偏好。
function initialTheme(): "light" | "dark" {
  let saved: string | null = null;
  try { saved = window.localStorage.getItem(THEME_KEY); } catch { /* 浏览器可能禁用本地存储。 */ }
  if (saved === "light" || saved === "dark") return saved;
  return window.matchMedia?.("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

function SessionGate({ notices }: { notices: ReturnType<typeof useNotices> }) {
  const [theme, setTheme] = useState(initialTheme);
  const account = useSession(notices.clear);
  const { session, branding } = account;
  const toggleTheme = () => setTheme((value) => value === "dark" ? "light" : "dark");
  const notifications = <ToastStack items={notices.items} dismiss={notices.dismiss} />;
  useModalFocus();
  useLayoutEffect(() => {
    document.documentElement.dataset.theme = theme;
    try { window.localStorage.setItem(THEME_KEY, theme); } catch { /* 当前会话仍可切换主题。 */ }
  }, [theme]);

  if (session.state === "checking") return (
    <main className="bootScreen" role="status"><SiteLogo logo={branding.logo} /><span>正在连接主控…</span></main>
  );
  if (session.state === "signedOut") return (
    <>
      <LoginScreen branding={branding} username={account.username} pending={account.pending("login")}
        error={account.loginError} clearError={account.clearError} submit={account.login}
        theme={theme} toggleTheme={toggleTheme} />
      {notifications}
    </>
  );
  return <Dashboard account={account} theme={theme} toggleTheme={toggleTheme} notifications={notifications} />;
}

export default function App() {
  const notices = useNotices();
  return (
    <NoticeContext.Provider value={notices.notify}>
      <MotionProvider><SessionGate notices={notices} /></MotionProvider>
    </NoticeContext.Provider>
  );
}
