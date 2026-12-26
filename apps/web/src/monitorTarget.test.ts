import { describe, expect, it } from "vitest";
import { linkMonitorFormRule } from "./formRules";
import { validateFormData } from "./formValidation";
import { monitorRequest, monitorTarget } from "./monitorTarget";

const initial = {
  id: 71, name: "跨区隧道", target_host: "fd42::2", interval_seconds: 62, retention_days: 16, enabled: true,
};

function monitorForm() {
  const values = new FormData();
  values.set("name", initial.name);
  values.set("target_host", initial.target_host);
  values.set("interval_seconds", String(initial.interval_seconds));
  values.set("retention_days", String(initial.retention_days));
  values.set("enabled", "on");
  return values;
}

describe("链路监测设置", () => {
  it("使用协议对应的方向资源新建，可选择任意合法保留期并自定义名称", () => {
    const values = monitorForm();
    for (const protocol of ["gre", "wireguard"]) {
      const target = monitorTarget(protocol, 7, 1, "node-a", "east");
      const request = monitorRequest(target.apiPath, values);
      expect(request.method).toBe("POST");
      expect(request.path).toBe(protocol === "gre" ? "/api/connection-endpoints/7/link-monitor" :
        "/api/wireguard/configs/7/link-monitor");
      expect(request.settings).toEqual({
        name: initial.name, target_host: initial.target_host, interval_seconds: 62, retention_days: 16, enabled: true,
      });
    }
  });

  it("暂停仅更新 enabled，不会覆盖已有名称、保留期与监测地址", () => {
    const values = monitorForm();
    values.set("name", "");
    values.delete("enabled");
    expect(monitorRequest("/api/not-used", values, initial)).toEqual({
      path: "/api/link-monitors/71", method: "PATCH", settings: { enabled: false },
    });
    values.set("name", " 线路 A ");
    values.set("retention_days", "43");
    expect(monitorRequest("", values, initial).settings).toEqual({ enabled: false, name: "线路 A", retention_days: 43 });
  });

  it("校验完整的时间区间、作用域与名称限制", () => {
    const values = monitorForm();
    const issues = () => validateFormData(values, linkMonitorFormRule, undefined);
    for (let days = 1; days <= 90; days += 1) {
      values.set("retention_days", String(days));
      expect(issues()).toEqual([]);
    }
    for (const invalid of ["0", "91", "2.5", ""]) {
      values.set("retention_days", invalid);
      expect(issues()[0].field).toBe("retention_days");
    }
    values.set("target_host", "fe80::1%..");
    values.set("name", "a".repeat(81));
    values.set("interval_seconds", "301");
    expect(issues().map((issue) => issue.field)).toEqual(["name", "target_host", "interval_seconds", "retention_days"]);
  });
});
