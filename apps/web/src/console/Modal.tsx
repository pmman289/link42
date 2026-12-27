import { useId, type ReactNode } from "react";
import { X } from "lucide-react";
import { DialogBackdrop } from "./dialogPresence";

type Props = {
  title: ReactNode;
  subtitle?: ReactNode;
  navigation?: ReactNode;
  className?: string;
  busy?: boolean;
  close: () => void;
  children: ReactNode;
};

/** 保持所有表单与确认窗口一致的标题、阻塞状态与键盘关闭入口。 */
export function Modal({ title, subtitle, navigation, className = "compactModal", busy, close, children }: Props) {
  const heading = useId();
  return (
    <DialogBackdrop>
      <section className={"modalPanel " + className} role="dialog" aria-modal="true" aria-labelledby={heading}>
        <header className="modalHeader">
          <div>
            <h2 id={heading}>{title}</h2>
            {subtitle && <p className="muted">{subtitle}</p>}
          </div>
          <button data-close-dialog aria-label="关闭" type="button" className="iconButton" disabled={busy} onClick={close}>
            <X size={18} />
          </button>
          {navigation}
        </header>
        {children}
      </section>
    </DialogBackdrop>
  );
}

type ConfirmProps = Pick<Props, "title" | "subtitle" | "busy" | "close"> & {
  confirm: () => void;
  label: string;
  children?: ReactNode;
  disabled?: boolean;
};

export function ConfirmDialog({ title, subtitle, busy, close, children, label, confirm, disabled }: ConfirmProps) {
  return (
    <Modal title={title} subtitle={subtitle} close={close} busy={busy}>
      <div className="stack">
        {children}
        <div className="actionRow">
          <button type="button" className="secondary" disabled={busy} onClick={close}>取消</button>
          <button type="button" className="danger" disabled={busy || disabled} onClick={confirm}>
            {busy ? "处理中…" : label}
          </button>
        </div>
      </div>
    </Modal>
  );
}
