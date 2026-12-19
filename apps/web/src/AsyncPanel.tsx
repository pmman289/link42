import { Component, Suspense, type ReactNode } from "react";

type Props = { name: string; children: ReactNode };

/** 某个按需模块下载失败时保留其他面板和未提交的表单。 */
export class AsyncPanel extends Component<Props, { failed: boolean }> {
  state = { failed: false };

  static getDerivedStateFromError() {
    return { failed: true };
  }

  render() {
    const { name, children } = this.props;
    if (this.state.failed) {
      return <div className="empty" role="alert">{name}暂时无法显示。请保留未保存的内容，再刷新页面重试。</div>;
    }
    return <Suspense fallback={<div className="empty" role="status">正在加载{name}…</div>}>
      {children}
    </Suspense>;
  }
}
