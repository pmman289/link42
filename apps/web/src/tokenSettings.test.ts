import { describe, expect, it } from "vitest";
import { lookingGlassTokenFormRule } from "./formRules";
import { validateFormData } from "./formValidation";
import { expiryInput, tokenSettings, tokenStatus } from "./tokenSettings";

const read = "looking_glass.nodes.read";
const route = "looking_glass.bird.route";
const initial = {
  name: "public", scopes: [read, route], enabled: true,
  expires_at: "2031-05-20T15:12:30.987654", revoked_at: null,
};
const now = Date.UTC(2030, 0, 1);

function fields(scopes: string[], expiration = "") {
  const data = new FormData();
  data.set("lg_name", " public ");
  data.set("lg_expires_at", expiration);
  for (const scope of scopes) data.append("lg_scopes", scope);
  return data;
}

describe("Looking Glass API 令牌", () => {
  it("新建按勾选结果授权，不能意外补全其他权限或提交空列表", () => {
    for (const selected of [read, route]) {
      expect(tokenSettings(fields([selected]))).toEqual({ name: "public", scopes: [selected], expires_at: null });
    }
    expect(validateFormData(fields([]), lookingGlassTokenFormRule, undefined)[0].field).toBe("lg_scopes");
    for (const invalid of [[], [read, read], ["unsupported"]]) expect(() => tokenSettings(fields(invalid))).toThrow(/权限/);
  });

  it("保存未改动的本地时间不会截断秒和微秒，禁用仅发送变化字段", () => {
    const form = fields([route, read], expiryInput(initial.expires_at));
    expect(tokenSettings(form, initial, now)).toEqual({ enabled: false });
    form.set("lg_enabled", "on");
    expect(tokenSettings(form, initial, now)).toEqual({});
    form.set("lg_scopes", read);
    form.set("lg_expires_at", "");
    expect(tokenSettings(form, initial, now)).toEqual({ expires_at: null, scopes: [read] });
  });

  it("修改时间按浏览器本地时间换算为 UTC，拒绝过去或不存在的时间", () => {
    const date = new Date(2031, 0, 2, 15, 4);
    const input = expiryInput(date.toISOString());
    expect(input).toBe("2031-01-02T15:04");
    expect(tokenSettings(fields([read], input), undefined, now).expires_at).toBe(date.toISOString());
    for (const invalid of ["2020-01-01T01:00", "2031-02-31T01:00", "bad"]) {
      expect(() => tokenSettings(fields([read], invalid), undefined, now)).toThrow(/过期时间/);
    }
  });

  it("到期秒立即失效，吊销优先于禁用，编辑已吊销项目不会启用旧密钥", () => {
    const end = Date.parse(initial.expires_at + "Z");
    expect(tokenStatus(initial, end - 1).active).toBe(true);
    expect(tokenStatus(initial, end)).toMatchObject({ active: false, expired: true, label: "已过期" });
    expect(tokenStatus({ ...initial, expires_at: null, enabled: false }).label).toBe("已停用");
    expect(tokenStatus({ ...initial, expires_at: "bad" }).active).toBe(false);
    const revoked = { ...initial, enabled: false, revoked_at: "2031-05-01T12:00" };
    expect(tokenStatus(revoked, end).label).toBe("已吊销");
    const form = fields([read]);
    form.set("lg_enabled", "on");
    expect(tokenSettings(form, revoked, now)).not.toHaveProperty("enabled");
  });
});
