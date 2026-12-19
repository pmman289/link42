/** 主控旧版无时区时间使用 UTC，带有偏移量的新时间无需转换。 */
export function parseApiDate(value: string): Date {
  const naive = /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2}(\.\d+)?)?$/.test(value);
  return new Date(naive ? value.replace(" ", "T") + "Z" : value);
}

// 格式化 API 返回的时间，空值展示为未记录。
export function formatDateTime(value: string | null | undefined): string {
  if (!value) return "未记录";
  const date = parseApiDate(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleString();
}

// 把 datetime-local 表单值转换成 ISO 字符串，空值返回 null。
export function localDateTimeToIso(value: FormDataEntryValue | null): string | null {
  const text = String(value || "").trim();
  if (!text) return null;
  const date = new Date(text);
  if (Number.isNaN(date.getTime())) {
    throw new Error("过期时间格式无效");
  }
  return date.toISOString();
}
