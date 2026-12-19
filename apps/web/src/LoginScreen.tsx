import { lazy, Suspense, useState, type FormEvent } from "react";
import { ArrowRight, CircleAlert, Eye, EyeOff, LoaderCircle, LockKeyhole, UserRound } from "lucide-react";
import { Brand, ThemeButton, type Branding, type ThemeControl } from "./ConsoleHeader";
import { AsyncPanel } from "./AsyncPanel";

const NetworkGlobe = lazy(() => import("./NetworkGlobe"));

type Props = ThemeControl & {
  branding: Branding;
  username: string;
  pending: boolean;
  error: string;
  clearError: () => void;
  submit: (event: FormEvent<HTMLFormElement>) => void;
};

export default function LoginScreen({ branding, username, pending, error, clearError, submit, theme, toggleTheme }: Props) {
  const [visible, setVisible] = useState(false);
  const [capsLock, setCapsLock] = useState(false);
  return (
    <main className="loginPage">
      <aside className="loginArtwork" aria-hidden="true">
        <Brand branding={branding} />
        <div className="loginSky">
          <AsyncPanel name="网络插图">
            <Suspense fallback={null}><NetworkGlobe /></Suspense>
          </AsyncPanel>
        </div>
        <div className="loginCaption">
          <strong>点对点网络管理</strong>
          <span>WireGuard <i /> GRE</span>
        </div>
      </aside>
      <section className="loginMain" aria-labelledby="login-title">
        <ThemeButton theme={theme} toggleTheme={toggleTheme} />
        <div className="loginPanel">
          <Brand branding={branding} />
          <h1 id="login-title">登录控制台</h1>
          <p>使用主控账号管理节点和网络连接</p>
          <form onSubmit={submit} onChange={clearError}>
            <label htmlFor="login-user">用户名</label>
            <div className="loginInput">
              <UserRound size={18} />
              <input id="login-user" name="username" defaultValue={username} autoComplete="username"
                spellCheck={false} autoCapitalize="none" placeholder="输入用户名" required />
            </div>
            <label htmlFor="login-pass">密码</label>
            <div className="loginInput">
              <LockKeyhole size={18} />
              <input id="login-pass" name="password" type={visible ? "text" : "password"}
                autoComplete="current-password" required placeholder="输入密码" aria-describedby={error ? "login-error" : undefined}
                onKeyUp={(event) => setCapsLock(event.getModifierState("CapsLock"))} onBlur={() => setCapsLock(false)} />
              <button className="toolButton" type="button" aria-pressed={visible} aria-label={visible ? "隐藏密码" : "显示密码"}
                title={visible ? "隐藏密码" : "显示密码"} onClick={() => setVisible(!visible)}>
                {visible ? <EyeOff size={18} /> : <Eye size={18} />}
              </button>
            </div>
            {capsLock && <small className="capsHint">大写锁定已开启</small>}
            {error && <div className="formError" role="alert" id="login-error"><CircleAlert size={17} />{error}</div>}
            <button className="loginSubmit" type="submit" disabled={pending}>
              {pending ? <>登录中<LoaderCircle className="spinning" size={18} /></> : <>登录<ArrowRight size={18} /></>}
            </button>
          </form>
        </div>
      </section>
    </main>
  );
}
