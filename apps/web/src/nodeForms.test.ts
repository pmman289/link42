import { expect, it } from "vitest";
import { nodeCreateFormRule, nodeEditFormRule } from "./formRules";
import { validateFormData } from "./formValidation";
import { nodeEndpointOptions, nodeFormPayload } from "./nodeForms";

const existing = { hostname: "gateway", endpoint_ips: ["host.local"], management_ip: "10.0.0.1", public_ip: "192.0.2.1" };

function draft(text: string) {
  const data = new FormData();
  data.set("controller_url", "https://panel.example.org");
  data.set("name", "node-a");
  data.set("endpoint_ip_draft", text);
  return data;
}

it("未点击加号的入口地址也能通过校验并被保存", () => {
  const form = draft(" 2001:db8::1, example.org,2001:db8::1 ");
  for (const rule of [nodeCreateFormRule, nodeEditFormRule]) {
    expect(validateFormData(form, rule, { endpointIps: [] })).toEqual([]);
  }
  const payload = nodeFormPayload(form, []);
  expect(payload.endpoint_ips).toEqual(["2001:db8::1", "example.org"]);
  expect(payload.topology_endpoint).toBe("2001:db8::1");
  expect(payload.public_ip).toBe("2001:db8::1");
});

it("拒绝空地址、异常分隔符、过长或过多的入口地址", () => {
  for (const text of [" , ", "bad host", "https://example.org", "a".repeat(256), Array.from({length: 33}, (_, i) => "n"+i).join(",")]) {
    expect(validateFormData(draft(text), nodeCreateFormRule, { endpointIps: [" "] }).length).toBeGreaterThan(0);
  }
});

it("只在旧节点没有入口字段时回退到主机名和独立地址", () => {
  expect(nodeEndpointOptions(existing)).toEqual(["host.local"]);
  expect(nodeEndpointOptions({ ...existing, endpoint_ips: [] })).toEqual(["192.0.2.1", "10.0.0.1", "gateway"]);
  const payload = nodeFormPayload(draft("new.local"), existing.endpoint_ips, existing);
  expect(payload.endpoint_ips).toEqual(["host.local", "new.local"]);
  for (const field of ["hostname", "management_ip", "public_ip", "controller_url"]) expect(payload).not.toHaveProperty(field);
});

it("长域名保存在入口列表，兼容字段只镜像能容纳的短地址", () => {
  const domain = "a".repeat(60) + ".example.org";
  const payload = nodeFormPayload(draft(domain), []);
  expect(payload.endpoint_ips).toEqual([domain]);
  expect(payload.management_ip).toBeNull();
  expect(nodeFormPayload(draft("new.local"), [], { ...existing, public_ip: existing.endpoint_ips[0] }).public_ip).toBe("new.local");
});

it("固定 IPv4 校验识别重复地址与非单主机前缀", () => {
  const form = draft("edge.example.org");
  for (const value of ["10.0.0.1,10.0.0.1/32", "2001:db8::1", "10.0.0.1/24", "10.0.0.256", ", "]) {
    form.set("internal_ipv4s", value);
    expect(validateFormData(form, nodeCreateFormRule, { endpointIps: [] })[0]?.field).toBe("internal_ipv4s");
  }
  form.set("internal_ipv4s", "10.0.0.1, 10.0.0.2/32");
  expect(validateFormData(form, nodeEditFormRule, { endpointIps: [] })).toEqual([]);
});

it("代理允许路径，拒绝凭据、非法端口、查询参数与 URL 片段", () => {
  const form = draft("edge.example.org");
  const issues = () => validateFormData(form, nodeEditFormRule, { endpointIps: [] });
  for (const value of ["file:///tmp/file", "https://user:secret@host", "http://host:0", "https://host?x=1", "https://host/#top"]) {
    form.set("github_proxy_url", value);
    expect(issues()[0]?.field).toBe("github_proxy_url");
  }
  form.set("github_proxy_url", "https://mirror.example.org/gh/");
  expect(issues()).toEqual([]);
});
