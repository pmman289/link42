import { describe, expect, it } from "vitest";
import { isCidrList, isIpAddress, managedWireGuardFormRule, wireGuardConfigFormRule, wireGuardPeerFormRule } from "./formRules";
import { validateFormData } from "./formValidation";
import { activeMiddleware, managedInterfacePayload, manualInterfacePayload, manualPeerPayload, middlewareDraft, suggestedManagedMtu } from "./wireguardForms";

function form(values: Record<string, string>) {
  const data = new FormData();
  for (const [key, value] of Object.entries(values)) data.set(key, value);
  return data;
}

const key = "A".repeat(43) + "=";

it("保留接口 DNS 并拒绝分隔符空列表、无效网卡名和同时清除替换密钥", () => {
  const values = form({ name: "wg0", dns: "192.0.2.2, dns.example.org" });
  expect(manualInterfacePayload(values, "update").dns).toEqual(["192.0.2.2", "dns.example.org"]);
  values.set("name", "-wg0");
  values.set("dns", Array.from({ length: 65 }, () => "10.0.0.1").join(","));
  values.set("tunnel_ips", " , ,");
  values.set("private_key", key);
  values.set("clear_private_key", "on");
  expect(validateFormData(values, wireGuardConfigFormRule, undefined).map((issue) => issue.field)).toEqual([
    "name", "tunnel_ips", "dns", "clear_private_key",
  ]);
  const peer = form({ public_key: key, preshared_key: key, clear_preshared_key: "on" });
  expect(validateFormData(peer, wireGuardPeerFormRule, undefined)[0]?.field).toBe("clear_preshared_key");
});

describe("手动 WireGuard 配置", () => {
  it("创建时使用单个请求提交接口和完整对端，更新接口时不带对端", () => {
    const values = form({
      name: "wg0", peer_public_key: key, peer_name: " 外部节点 ", peer_allowed_ips: "10.0.0.1/32,\nfd00::1/128",
      peer_endpoint_host: "example.org", peer_endpoint_port: "1234", peer_persistent_keepalive: "0",
      peer_custom_config: "PersistentKeepalive = 12", peer_preshared_key: key,
    });
    expect(validateFormData(values, wireGuardConfigFormRule, undefined)).toEqual([]);
    const peer = manualPeerPayload(form({
      name: "外部节点", public_key: key, allowed_ips: "10.0.0.1/32,fd00::1/128", endpoint_host: "example.org",
      endpoint_port: "1234", persistent_keepalive: "0", peer_custom_config: "PersistentKeepalive = 12", preshared_key: key,
    }));
    expect(manualInterfacePayload(values, "create")).toMatchObject({ name: "wg0", peer });
    expect(peer).toMatchObject({ endpoint_port: 1234, persistent_keepalive: 0, allowed_ips: ["10.0.0.1/32", "fd00::1/128"] });
    expect(manualInterfacePayload(values, "update")).not.toHaveProperty("peer");
    expect(manualInterfacePayload(form({ name: "wg0" }), "create")).not.toHaveProperty("peer");
  });

  it("创建和单独编辑均要求入口成对填写", () => {
    for (const prefix of ["", "peer_"]) {
      const rule = prefix ? wireGuardConfigFormRule : wireGuardPeerFormRule;
      const data = form({ name: "wg0", [prefix + "public_key"]: key, [prefix + "endpoint_host"]: "example.org" });
      expect(validateFormData(data, rule, undefined).map((item) => item.field)).toEqual([prefix + "endpoint_port"]);
      data.delete(prefix + "endpoint_host");
      data.set(prefix + "endpoint_port", "51820");
      expect(validateFormData(data, rule, undefined).map((item) => item.field)).toEqual([prefix + "endpoint_host"]);
    }
  });

  it("阻止多段和密钥混入高级配置，保留注释和钩子", () => {
    for (const value of ["[Peer]", "# a\n [Interface]", "privateKEY = abc", " PresharedKey= abc", "abc\0def"]) {
      const data = form({ name: "wg0", interface_custom_config: value });
      expect(validateFormData(data, wireGuardConfigFormRule, undefined)[0]?.field).toBe("interface_custom_config");
    }
    const data = form({ name: "wg0", interface_custom_config: "# [Peer]\nPostUp = echo ok" });
    expect(validateFormData(data, wireGuardConfigFormRule, undefined)).toEqual([]);
  });

  it("接口名与 API 接受的字符和长度一致", () => {
    for (const name of [".", "..", "接入", "a".repeat(16)]) {
      expect(validateFormData(form({ name }), wireGuardConfigFormRule, undefined)[0]?.field).toBe("name");
    }
  });
});

describe("受管连接的中间层参数", () => {
  it("仅启用中间层时推荐相应的 MTU，停用后仍使用导入值", () => {
    const draft = middlewareDraft();
    expect(suggestedManagedMtu(draft, 1376)).toBe(1376);
    expect(suggestedManagedMtu({ ...draft, type: "udp2raw", enabled: true }, 1376)).toBe(1300);
    expect(suggestedManagedMtu({ ...draft, type: "mimic", enabled: true }, 1376)).toBe(1408);
    expect(suggestedManagedMtu({ ...draft, type: "udp2raw" }, 1376)).toBe(1376);
  });

  it("停用后按直连校验，无需补齐不可见参数", () => {
    const values = form({ local_endpoint_host: "192.0.2.1" });
    for (const type of ["udp2raw", "mimic"] as const) {
      const middlewareType = activeMiddleware({ ...middlewareDraft(), type });
      const issues = validateFormData(values, managedWireGuardFormRule, { middlewareType, requirePeerNode: false });
      expect(issues.filter(({ field }) => field?.startsWith(type) || field?.endsWith("listen_port"))).toEqual([]);
      expect(managedInterfacePayload(values, middlewareType)).toMatchObject({ udp2raw: null, mimic: null });
    }
  });

  it("保留手动 MTU 以及显式为 0 的 mimic 参数", () => {
    const values = form({
      mtu: "1388", mimic_enabled: "on", mimic_padding: "0",
      mimic_handshake_interval: "0", mimic_keepalive_interval: "0",
    });
    expect(managedInterfacePayload(values, "mimic")).toMatchObject({
      mtu: 1388, udp2raw: null,
      mimic: { padding: 0, handshake_interval: 0, keepalive_interval: 0 },
    });
  });
});

it("地址校验拒绝前导零和 URL 片段，保留合法的 IPv6 地址和作用域", () => {
  for (const value of ["010.0.0.1", "::1]/path", "::1\n:2", "1000.0.0.0"]) expect(isIpAddress(value)).toBe(false);
  for (const value of ["10.0.0.1", "::ffff:192.0.2.128", "fe80::1%eth0"]) expect(isIpAddress(value)).toBe(true);
  for (const value of ["10.0.0.1 /32", "fe80::1%eth0/128", "1.02.3.4/24"]) expect(isCidrList(value)).toBe(false);
});

describe("双端 WireGuard 表单", () => {
  it("保留真实入口和映射端口，零保活间隔不变，空口令让主控沿用已存配置", () => {
    const values = form({
      local_interface_name: " wg-l ", peer_interface_name: "wg-r", persistent_keepalive: "0",
      peer_listen_port: "51820", local_listen_port: "51821",
      local_endpoint_host: "192.0.2.1 ", peer_endpoint_host: " 192.0.2.2",
      local_endpoint_port: "61001", peer_endpoint_port: "61002",
      udp2raw_enabled_state: "on", udp2raw_server_connect_host: "203.0.113.5",
      udp2raw_server_side: "peer", udp2raw_password: " ",
    });
    const result = managedInterfacePayload(values, "udp2raw");
    expect(result).toMatchObject({
      local_interface_name: "wg-l", peer_interface_name: "wg-r", persistent_keepalive: 0,
      local_endpoint_host: "192.0.2.1", peer_endpoint_host: "192.0.2.2",
      local_endpoint_port: 61001, peer_endpoint_port: 61002,
      udp2raw: { password: null, server_connect_host: "203.0.113.5", server_forward_port: null }, mimic: null,
    });
    values.set("peer_listen_port", "51000");
    expect(managedInterfacePayload(values, "udp2raw").udp2raw).toMatchObject({ server_forward_port: null });
    values.set("udp2raw_server_forward_port", "51820");
    expect(managedInterfacePayload(values, "udp2raw").udp2raw).toMatchObject({ server_forward_port: 51820 });
    expect(managedInterfacePayload(values, "none").udp2raw).toBeNull();
  });

  it("启用 udp2raw 时允许只填写代理入口，不要求填写被锁定的原始入口", () => {
    const values = form({ udp2raw_server_connect_host: "192.0.2.7" });
    const missing = (middlewareType: "udp2raw" | "none") =>
      validateFormData(values, managedWireGuardFormRule, { middlewareType, requirePeerNode: false })
        .some((issue) => issue.field === "local_endpoint_host");
    expect(missing("udp2raw")).toBe(false);
    expect(missing("none")).toBe(true);
  });
});
