// 把逗号或换行分隔的输入转换成去空后的列表。
export function splitList(value: string): string[] {
  // 将输入框中的逗号或换行分隔内容转换成 API 需要的数组；不要按冒号切分，IPv6 会用到 "::"。
  return value
    .split(/[,\n]+/)
    .map((item) => item.trim())
    .filter(Boolean);
}

// 对字符串列表去重，并保留第一次出现的顺序。
export function uniqueList(values: string[]): string[] {
  const seen = new Set<string>();
  const result: string[] = [];
  for (const value of values) {
    const trimmed = value.trim();
    if (!trimmed || seen.has(trimmed)) continue;
    seen.add(trimmed);
    result.push(trimmed);
  }
  return result;
}

// 从表单字段读取可选整数，空值返回 null。
export function optionalInt(value: FormDataEntryValue | null, label = "数值"): number | null {
  const text = String(value || "").trim();
  if (!text) return null;
  if (!/^-?\d+$/.test(text)) {
    throw new Error(`${label}必须是整数`);
  }
  const parsed = Number(text);
  if (!Number.isSafeInteger(parsed)) {
    throw new Error(`${label}超出可支持范围`);
  }
  return parsed;
}

/** 读取经过去空处理的纯文本字段。 */
export function formText(form: FormData, name: string): string {
  return String(form.get(name) ?? "").trim();
}

/** 输入框中的未添加地址也属于本次提交，和已添加地址一起规范化。 */
export function submittedEndpoints(entries: string[], draft: string): string[] {
  return uniqueList([...entries, ...splitList(draft)]);
}
