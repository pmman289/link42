import { useLayoutEffect, useRef, useState } from "react";
import { CircleHelp } from "lucide-react";

/** 各协议的表单只需标注对应分区，导航顺序跟随实际渲染的字段。 */
export default function ConfigNavigation() {
  const root = useRef<HTMLDivElement>(null);
  const [sections, setSections] = useState<HTMLElement[]>([]);
  const [active, setActive] = useState(0);
  const [hints, setHints] = useState(true);

  useLayoutEffect(() => {
    const header = root.current?.closest(".modalHeader");
    const panel = root.current?.closest<HTMLElement>(".modalPanel");
    if (!header || !panel) return;
    const targets = Array.from(panel.querySelectorAll<HTMLElement>("[data-jump]"));
    setSections(targets);

    function update() {
      if (!panel || !header || !targets.length) return;
      const top = header.getBoundingClientRect().bottom + 24;
      const atEnd = panel.scrollTop > 0 && panel.scrollTop + panel.clientHeight >= panel.scrollHeight - 2;
      const index = targets.findIndex((target) => target.getBoundingClientRect().top > top);
      setActive(atEnd || index < 0 ? targets.length - 1 : Math.max(0, index - 1));
    }

    const observer = new ResizeObserver(() => {
      panel.style.scrollPaddingTop = header.clientHeight + 16 + "px";
      update();
    });
    observer.observe(header);
    for (const target of targets) observer.observe(target);
    panel.addEventListener("scroll", update, { passive: true });
    return () => {
      panel.removeEventListener("scroll", update);
      panel.style.removeProperty("scroll-padding-top");
      observer.disconnect();
    };
  }, []);

  function jump(index: number) {
    const section = sections[index];
    const panel = root.current?.closest(".modalPanel");
    if (!section || !panel) return;
    if (index === 0) panel.scrollTop = 0;
    else section.scrollIntoView({ block: "start" });
    section.tabIndex = -1;
    section.focus({ preventScroll: true });
  }

  return (
    <div ref={root} className="configNavigation">
      <nav aria-label="配置分区">
        {sections.map((section, index) => (
          <button type="button" key={index} className="configJump" aria-current={active === index ? "location" : undefined}
            onClick={() => jump(index)}>{section.dataset.jump}</button>
        ))}
      </nav>
      <label className="configJumpSelect">
        <span>跳转到</span>
        <select aria-label="跳转到配置分区" value={active} onChange={(event) => jump(Number(event.target.value))}>
          {sections.map((section, index) => <option key={index} value={index}>{section.dataset.jump}</option>)}
        </select>
      </label>
      <button type="button" className="configHelp" aria-pressed={hints}
        title={hints ? "仅在编辑时显示字段说明" : "显示所有字段说明"} onClick={() => setHints(!hints)}>
        <CircleHelp size={15} />字段说明
      </button>
    </div>
  );
}
