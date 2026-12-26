import { lazy, Suspense, useState, type FormEvent } from "react";
import { ArrowRight, ChevronDown, CircleAlert, Eye, EyeOff, KeyRound, LoaderCircle, UserRound } from "lucide-react";
import { Brand, ThemeButton, type Branding, type ThemeControl } from "./ConsoleHeader";
import { AsyncPanel } from "./AsyncPanel";

const NetworkTerrain = lazy(() => import("./NetworkTerrain"));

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
      <section className="loginMain" aria-labelledby="login-title">
        <header className="loginHeader">
          <Brand branding={branding} />
          <ThemeButton theme={theme} toggleTheme={toggleTheme} />
        </header>
        <div className="loginPanel">
          <h1 id="login-title">登录控制台</h1>
          <p>使用主控账号管理节点与点对点链路</p>
          <form onSubmit={submit} onChange={clearError} aria-busy={pending}>
            <label htmlFor="login-user">用户名</label>
            <div className="loginInput">
              <UserRound size={17} />
              <input id="login-user" name="username" defaultValue={username} autoComplete="username"
                spellCheck={false} autoCapitalize="none" placeholder="输入用户名" required />
            </div>
            <label htmlFor="login-pass">密码</label>
            <div className="loginInput">
              <KeyRound size={17} />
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
          <details className="loginHelp">
            <summary>如何获取初始密码？<ChevronDown size={15} /></summary>
            <p>首次启动后，请在主控的配置目录中查看 <code>initial-admin-password</code> 文件。修改密码后文件会自动删除。</p>
          </details>
        </div>
        <div className="loginFoot"><span>WireGuard</span><i />GRE</div>
      </section>
      <aside className="loginArtwork" aria-hidden="true">
        <AsyncPanel name="示意图"><Suspense fallback={null}><NetworkTerrain /></Suspense></AsyncPanel>
      </aside>
    </main>
  );
}
