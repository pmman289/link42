import { useContext, useId, useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent } from "react";
import { Check, ChevronDown, MapPin, X } from "lucide-react";
import { useNetwork } from "../console/useNetwork";
import { Field, FieldLabelContext } from "../Fields";
import { filterRegions, regionKey, regionOptionName, regionOptions } from "../regions";

type Props = { initial?: string | null; disabled: boolean };

export function RegionField({ initial, disabled }: Props) {
  const [value, setValue] = useState(initial ?? "");
  const group = regionKey({ region: value });
  const hint = group ? "自动归入「" + group + "」，用于节点列表和拓扑。" : "选择地域后自动分组，支持搜索地名或缩写。";
  return <Field label="节点地域" hint={hint}>
    <RegionPicker value={value} onChange={setValue} disabled={disabled} />
  </Field>;
}

function RegionPicker({ value, onChange, disabled }: {
  value: string; onChange: (value: string) => void; disabled: boolean;
}) {
  const { nodes } = useNetwork();
  const label = useContext(FieldLabelContext);
  const id = useId();
  const field = useRef<HTMLInputElement>(null);
  const menu = useRef<HTMLDivElement>(null);
  const original = useRef(value);
  const [query, setQuery] = useState<string | null>(null);
  const [active, setActive] = useState(-1);
  // 打开编辑器后，后台轮询不应改变选项顺序或覆盖输入中的旧地域。
  const [options] = useState(() => regionOptions(nodes));
  const choices = useMemo(() => filterRegions(options, query ?? ""), [options, query]);
  const selected = regionOptionName(value);
  const custom = !!query?.trim() && !choices.some(({ name }) => name === selected);
  const count = choices.length + Number(custom);
  const open = query !== null && !disabled;

  useLayoutEffect(() => {
    const list = menu.current;
    const input = field.current;
    const panel = input?.closest(".modalPanel");
    if (!open || !list || !input || !panel) return;
    const position = () => {
      const rect = input.getBoundingClientRect();
      const bounds = panel.getBoundingClientRect();
      const screen = window.visualViewport;
      const top = Math.max(panel.querySelector(".modalHeader")?.getBoundingClientRect().bottom ?? bounds.top,
        screen?.offsetTop ?? 0);
      const bottom = Math.min(bounds.bottom, screen ? screen.offsetTop + screen.height : window.innerHeight);
      const above = rect.top - top;
      const below = bottom - rect.bottom;
      list.dataset.above = String(below < 246 && above > below);
      list.style.maxHeight = Math.max(86, Math.min(274, Math.max(above, below) - 14)) + "px";
    };
    position();
    panel.addEventListener("scroll", position);
    window.addEventListener("resize", position);
    window.visualViewport?.addEventListener("resize", position);
    return () => {
      panel.removeEventListener("scroll", position);
      window.removeEventListener("resize", position);
      window.visualViewport?.removeEventListener("resize", position);
    };
  }, [open]);

  useLayoutEffect(() => {
    const list = menu.current;
    const option = list?.children[active] as HTMLElement | undefined;
    if (!list || !option) return;
    if (option.offsetTop < list.scrollTop) list.scrollTop = option.offsetTop;
    else if (option.offsetTop + option.offsetHeight > list.scrollTop + list.clientHeight) {
      list.scrollTop = option.offsetTop + option.offsetHeight - list.clientHeight;
    }
  }, [active, query]);

  function show() {
    original.current = value;
    field.current?.focus({ preventScroll: true });
    field.current?.select();
    setActive(-1);
    setQuery("");
  }

  function choose(name: string) {
    onChange(name);
    original.current = name;
    setQuery(null);
    field.current?.focus({ preventScroll: true });
  }

  function dismiss() {
    // 搜索到一半就点到别处时不保存搜索词。未收录的完整名称仍可像旧表单一样输入。
    if (custom && choices.length) onChange(original.current);
    setQuery(null);
  }

  function keyDown(event: KeyboardEvent<HTMLInputElement>) {
    if (event.nativeEvent.isComposing) return;
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      if (!open) show();
      const down = event.key === "ArrowDown";
      setActive(!open || active < 0 ? (down ? 0 : count - 1)
        : Math.max(0, Math.min(count - 1, active + (down ? 1 : -1))));
    } else if (open && (event.key === "Escape" || event.key === "Enter")) {
      event.preventDefault();
      choose(event.key === "Escape" ? original.current : choices[active]?.name ?? value.trim());
    }
  }

  return <div className="regionPicker">
    <div className="regionControl" data-open={open}>
      <MapPin size={15} aria-hidden="true" />
      <input name="region" value={value} ref={field} maxLength={80} autoComplete="off" disabled={disabled}
        role="combobox" aria-autocomplete="list" aria-expanded={open} aria-controls={open ? id : undefined}
        aria-activedescendant={open && active >= 0 && active < count ? id + "-" + active : undefined}
        aria-label={label?.label} aria-labelledby={label?.labelId} aria-describedby={label?.hintId} placeholder="选择或搜索地域"
        onClick={() => { if (!open) show(); }} onBlur={dismiss} onKeyDown={keyDown}
        onChange={(event) => {
          if (!open) original.current = value;
          const text = event.currentTarget.value;
          onChange(text);
          setQuery(text);
          setActive(text.trim() ? 0 : -1);
          if (menu.current) menu.current.scrollTop = 0;
        }} />
      {value && <button type="button" tabIndex={-1} className="toolButton" disabled={disabled} aria-label="清空节点地域"
        onMouseDown={(event) => event.preventDefault()} onClick={() => choose("")}><X size={14} /></button>}
      <button type="button" tabIndex={-1} className="toolButton regionArrow" aria-label={open ? "收起地域列表" : "展开地域列表"}
        disabled={disabled} onMouseDown={(event) => event.preventDefault()} onClick={() => open ? dismiss() : show()}>
        <ChevronDown size={16} />
      </button>
    </div>
    {open && <div id={id} ref={menu} role="listbox" aria-label="可选地域" className="regionChoices"
      onMouseDown={(event) => event.preventDefault()}>
      {choices.map(({ name, group }, index) => <div key={name} id={id + "-" + index} role="option"
        aria-selected={selected === name} data-active={index === active} onClick={() => choose(name)}>
        <span>{name}</span>
        {group !== name && <small>{group}</small>}
        {selected === name && <Check size={14} aria-hidden="true" />}
      </div>)}
      {custom && <div role="option" id={id + "-" + choices.length} aria-selected="false" data-active={active === choices.length}
        onClick={() => choose(value.trim())}>
        <span>使用「{value.trim()}」</span><small>自定义</small>
      </div>}
    </div>}
  </div>;
}
