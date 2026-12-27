import React, { createContext, useId } from "react";

export const FieldLabelContext = createContext<{ label: string; labelId: string; hintId?: string } | null>(null);

// 渲染统一表单字段，自动展示必填标记。
export function Field({
  label,
  hint,
  wide = false,
  requiredMark,
  children,
}: {
  label: string;
  hint?: string;
  wide?: boolean;
  requiredMark?: boolean;
  children: React.ReactNode;
}) {
  const fieldId = useId();
  const labelId = `${fieldId}-label`;
  const hintId = hint ? `${fieldId}-hint` : undefined;
  const required = requiredMark ?? hasRequiredControl(children);
  const childElements = React.Children.toArray(children).filter(React.isValidElement);
  const canUseNativeLabel = childElements.length === 1
    && typeof childElements[0].type === "string"
    && ["input", "select", "textarea"].includes(childElements[0].type);
  const content = (
    <>
      <span className="fieldLabel" id={labelId}>
        {label}
        {required && <span className="requiredMark" aria-label="必填">*</span>}
      </span>
      <FieldLabelContext.Provider value={{ label, labelId, hintId }}>{children}</FieldLabelContext.Provider>
      {hint && <small id={hintId}>{hint}</small>}
      <small id={`${fieldId}-error`} className="fieldError" hidden />
    </>
  );
  return canUseNativeLabel
    ? <label className={wide ? "field wideField" : "field"}>{content}</label>
    : <div className={wide ? "field wideField" : "field"} role="group" aria-labelledby={labelId}>{content}</div>;
}

// 递归判断字段内是否存在启用状态的 required 控件。
function hasRequiredControl(children: React.ReactNode): boolean {
  let required = false;
  React.Children.forEach(children, (child) => {
    if (required || !React.isValidElement(child)) return;
    const props = child.props as {
      required?: boolean;
      disabled?: boolean;
      children?: React.ReactNode;
    };
    if (props.required && !props.disabled) {
      required = true;
      return;
    }
    if (props.children && hasRequiredControl(props.children)) {
      required = true;
    }
  });
  return required;
}

// 渲染带标题和说明的表单区块。
const sectionNames: Record<string, string> = {
  "接口与隧道地址": "接口", "连接地址与路由": "地址与路由",
  "隧道地址与路由": "隧道与路由", "连接中间层": "中间层", "链路参数": "参数", "高级配置": "高级",
};

export function FormSection({
  title,
  hint,
  children,
  tone = "default",
}: {
  title: string;
  hint?: string;
  children: React.ReactNode;
  tone?: "default" | "middleware";
}) {
  return (
    <section data-jump={tone === "middleware" ? undefined : sectionNames[title] || title} className={`formSection wideField ${tone === "middleware" ? "middlewareSection" : ""}`}>
      <div className="formSectionHeader">
        <h3>{title}</h3>
        {hint && <p>{hint}</p>}
      </div>
      <div className="formSectionGrid">
        {children}
      </div>
    </section>
  );
}
