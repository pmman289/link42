import type { Notify } from "./types";

export type FormValues = Record<string, FormDataEntryValue | FormDataEntryValue[]>;

export type FormValidationIssue = {
  field?: string;
  message: string;
};

export type FormFieldRule<Context = unknown> = {
  name: string;
  label: string;
  required?: boolean | ((values: FormValues, context: Context) => boolean);
  validate?: (
    value: FormDataEntryValue | FormDataEntryValue[] | undefined,
    values: FormValues,
    context: Context,
  ) => string | null;
};

export type FormRule<Context = unknown> = {
  fields: FormFieldRule<Context>[];
  validate?: (values: FormValues, context: Context) => FormValidationIssue[];
};

export class FormValidationError extends Error {
  issues: FormValidationIssue[];

  /** 保存全部校验问题，供提交入口和界面统一处理。 */
  constructor(issues: FormValidationIssue[]) {
    super(issues[0]?.message || "表单内容有误，请检查后重试");
    this.name = "FormValidationError";
    this.issues = issues;
  }
}

/** 把 FormData 转换成按字段名索引的值对象，并保留同名多值字段。 */
export function formDataValues(formData: FormData): FormValues {
  const values: FormValues = Object.create(null);
  for (const [name, value] of formData.entries()) {
    const existing = values[name];
    if (existing === undefined) {
      values[name] = value;
    } else if (Array.isArray(existing)) {
      existing.push(value);
    } else {
      values[name] = [existing, value];
    }
  }
  return values;
}

/** 判断字段值是否为空；空文件、空字符串和空数组都视为空值。 */
export function isEmptyFormValue(value: FormDataEntryValue | FormDataEntryValue[] | undefined): boolean {
  if (value === undefined) return true;
  if (Array.isArray(value)) return value.length === 0 || value.every((item) => isEmptyFormValue(item));
  if (value instanceof File) return value.size === 0;
  return value.trim() === "";
}

/** 执行纯数据表单校验，返回全部字段和跨字段问题。 */
export function validateFormData<Context>(
  formData: FormData,
  rule: FormRule<Context>,
  context: Context,
): FormValidationIssue[] {
  const values = formDataValues(formData);
  const issues: FormValidationIssue[] = [];
  for (const fieldRule of rule.fields) {
    const value = values[fieldRule.name];
    const required = typeof fieldRule.required === "function"
      ? fieldRule.required(values, context)
      : Boolean(fieldRule.required);
    if (required && isEmptyFormValue(value)) {
      issues.push({ field: fieldRule.name, message: `${fieldRule.label}为必填项` });
      continue;
    }
    if (!isEmptyFormValue(value) && fieldRule.validate) {
      const message = fieldRule.validate(value, values, context);
      if (message) issues.push({ field: fieldRule.name, message });
    }
  }
  if (rule.validate) issues.push(...rule.validate(values, context));
  return issues;
}

/** 清除表单控件上一次留下的自定义错误状态。 */
export function clearFormValidation(form: HTMLFormElement): void {
  for (const message of form.querySelectorAll<HTMLElement>(".fieldError:not([hidden])")) {
    message.textContent = "";
    message.hidden = true;
  }
  for (const control of Array.from(form.elements)) {
    if (isValidatableControl(control)) {
      control.setCustomValidity("");
      control.removeAttribute("aria-invalid");
      control.removeAttribute("aria-errormessage");
    }
  }
}

/** 先校验，再进入互斥写入。失败时不禁用表单，避免原生提示和键盘焦点随禁用丢失。 */
export function prepareForm<Context = undefined>(
  form: HTMLFormElement,
  rule: FormRule<Context>,
  notify: Notify,
  context: Context = undefined as Context,
): FormData | null {
  try {
    return validateForm(form, rule, context);
  } catch (error) {
    if (!(error instanceof FormValidationError)) throw error;
    notify("error", error.message);
    return null;
  }
}

/** 校验 HTML 表单，失败时标记并聚焦首个错误字段。 */
export function validateForm<Context = undefined>(
  form: HTMLFormElement,
  rule: FormRule<Context>,
  context: Context = undefined as Context,
): FormData {
  clearFormValidation(form);
  const formData = new FormData(form);
  const issues = validateFormData(formData, rule, context);
  if (issues.length === 0) return formData;

  for (const issue of issues) {
    if (!issue.field) continue;
    const control = namedFormControl(form, issue.field);
    if (!control) continue;
    control.setCustomValidity(issue.message);
    control.setAttribute("aria-invalid", "true");
    // 自定义规则留在字段旁。Firefox 原生浮层可能盖住下方的提交按钮并吃掉下一次点击。
    const message = control.closest(".field")?.querySelector<HTMLElement>(":scope > .fieldError");
    if (message) {
      message.textContent = issue.message;
      message.hidden = false;
      control.setAttribute("aria-errormessage", message.id);
    }
  }
  form.addEventListener("input", clearAfterChange);
  form.addEventListener("change", clearAfterChange);
  const firstField = issues.find((issue) => issue.field)?.field;
  const firstControl = firstField ? namedFormControl(form, firstField) : null;
  firstControl?.focus();
  throw new FormValidationError(issues);
}

/** 查找指定名称下第一个可校验的表单控件。 */
function namedFormControl(form: HTMLFormElement, name: string): HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement | null {
  const item = form.elements.namedItem(name);
  // 选择器的命名值由隐藏字段提交，原生错误提示和焦点应落在用户实际操作的组合框。
  if (item instanceof HTMLInputElement && item.type === "hidden") {
    return item.closest(".endpointSelect")?.querySelector<HTMLInputElement>("input[role=combobox]:not(:disabled)") ?? null;
  }
  if (isValidatableControl(item)) return item;
  if (item instanceof RadioNodeList) {
    for (const entry of Array.from(item)) {
      if (isValidatableControl(entry)) return entry;
    }
  }
  return null;
}

/** 判断元素是否支持浏览器原生表单校验接口。 */
function isValidatableControl(value: unknown): value is HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement {
  return value instanceof HTMLInputElement || value instanceof HTMLSelectElement || value instanceof HTMLTextAreaElement;
}

/** 跨字段规则的错误也可能由修改另一项解决，不能让旧提示拦截下一次提交。 */
function clearAfterChange(event: Event): void {
  const form = event.currentTarget;
  if (!(form instanceof HTMLFormElement)) return;
  form.removeEventListener("input", clearAfterChange);
  form.removeEventListener("change", clearAfterChange);
  clearFormValidation(form);
}
