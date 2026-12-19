import { describe, expect, it } from "vitest";
import { managedGreFormRule, manualGreFormRule } from "./formRules";
import { validateFormData } from "./formValidation";
import { managedGrePayload, manualGrePayload } from "./greForms";

function managedForm() {
  const form = new FormData();
  form.set("local_interface_name", "gre0");
  form.set("peer_interface_name", "gre1");
  form.set("local_tunnel_ips", "10.42.0.1/30");
  form.set("peer_tunnel_ips", "10.42.0.2/30");
  form.set("local_outer_ip", "2001:db8::1");
  form.set("peer_outer_ip", "2001:db8::2");
  form.set("risk_accepted", "on");
  return form;
}

describe("GRE 配置表单", () => {
  it("拒绝等价的双端 IPv6 和单端覆盖地址", () => {
    const same = managedForm();
    same.set("local_outer_ip", "2001:db8:0:0:0:0:0:2");
    expect(validateFormData(same, managedGreFormRule, undefined)[0]?.field).toBe("peer_outer_ip");
    const form = managedForm();
    form.set("local_bind_ip", "2001:db8:0:0:0:0:0:2");
    expect(validateFormData(form, managedGreFormRule, undefined)[0]?.field).toBe("local_bind_ip");
    form.set("local_remote_ip", "2001:db8::3");
    expect(validateFormData(form, managedGreFormRule, undefined)).toEqual([]);
  });

  it("保留 GRE Key 和封装限制为零的明确设置", () => {
    const form = managedForm();
    form.set("encaplimit_enabled", "on");
    form.set("encaplimit", "0");
    form.set("gre_key", "0");
    expect(validateFormData(form, managedGreFormRule, undefined)).toEqual([]);
    expect(managedGrePayload(form)).toMatchObject({
      mtu: 1456, gre_key: "0", encaplimit: 0, peer_remote_ip: null, risk_accepted: true,
      peer_tunnel_ips: ["10.42.0.2/30"],
    });
  });

  it("IPv4 单端配置使用相同的选项转换和独立的地址字段", () => {
    const form = new FormData();
    form.set("interface_name", "gre0");
    form.set("outer_local_ip", "192.0.2.1");
    form.set("outer_remote_ip", "192.0.2.2");
    form.set("tunnel_ips", "10.42.0.1/30");
    form.set("risk_accepted", "on");
    expect(validateFormData(form, manualGreFormRule, undefined)).toEqual([]);
    expect(manualGrePayload(form)).toMatchObject({
      mtu: 1476, gre_key: null, encaplimit: null, outer_local_ip: "192.0.2.1",
      peer_interface_name: null, peer_tunnel_ips: [], routes: [],
    });
  });
});
