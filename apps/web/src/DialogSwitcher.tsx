/** 切换同一弹窗中的任务，保留隐藏面板里的表单和只显示一次的凭据。 */
export function DialogSwitcher<T extends string>({ label, options, active, select, disabled }: {
  label: string;
  options: ReadonlyArray<readonly [T, string]>;
  active: T;
  select: (key: T) => void;
  disabled?: boolean;
}) {
  return (
    <div role="group" className="dialogSwitcher" aria-label={label}>
      {options.map(([id, title]) => (
        <button key={id} type="button" disabled={disabled} aria-controls={id} aria-pressed={active === id}
          onClick={(event) => {
            select(id);
            event.currentTarget.closest(".modalPanel")?.scrollTo(0, 0);
          }}>
          {title}
        </button>
      ))}
    </div>
  );
}
