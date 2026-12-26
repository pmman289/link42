import { describe, expect, it } from "vitest";
import { validateFormData } from "./formValidation";
import {
  loginFormRule,
  managedGreFormRule,
  manualGreFormRule,
  managedWireGuardFormRule,
  nodeCreateFormRule,
  settingsFormRule,
} from "./formRules";

/** 根据普通对象构造浏览器 FormData，便于纯规则测试。 */
function formData(values: Record<string, string>): FormData {
  const data = new FormData();
  for (const [name, value] of Object.entries(values)) data.set(name, value);
  return data;
}

describe("统一表单规则", () => {
  it("不能把全空白新密码误当作留空", () => {
    const data = formData({ controller_url: "https://example.org", username: "operator", site_title: "Link42", new_password: "      " });
    expect(validateFormData(data, settingsFormRule, undefined)).toEqual([expect.objectContaining({ field: "new_password" })]);
    data.set("new_password", "");
    expect(validateFormData(data, settingsFormRule, undefined)).toEqual([]);
  });

  it("按数值检测有前导零的 UDP 端口冲突", () => {
    const data = managedWireGuardData({ local_listen_port: "023001", udp2raw_raw_mode: "udp", udp2raw_server_listen_port: "051821" });
    const issues = validateFormData(data, managedWireGuardFormRule, { middlewareType: "udp2raw", requirePeerNode: true });
    expect(issues.map((issue) => issue.field)).toEqual(expect.arrayContaining(["local_listen_port", "peer_listen_port"]));
  });

  it("会聚合登录表单的必填错误", () => {
    const issues = validateFormData(formData({}), loginFormRule, undefined);

    expect(issues.map((issue) => issue.field)).toEqual(["username", "password"]);
  });

  it("允许设置表单的新密码留空，但拒绝过短密码", () => {
    const base = {
      controller_url: "https://link42.example.com",
      username: "pmman",
      site_title: "Link42",
    };

    expect(validateFormData(formData(base), settingsFormRule, undefined)).toEqual([]);
    expect(validateFormData(formData({ ...base, new_password: "12345" }), settingsFormRule, undefined)[0]?.field).toBe("new_password");
  });

  it("拒绝主控地址中的路径、查询参数和凭据", () => {
    const base = { username: "pmman", site_title: "Link42" };
    for (const controller_url of [
      "https://link42.example.com/panel",
      "https://link42.example.com/?next=1",
      "https://user:password@link42.example.com",
    ]) {
      expect(validateFormData(formData({ ...base, controller_url }), settingsFormRule, undefined)).toEqual([
        expect.objectContaining({ field: "controller_url" }),
      ]);
    }
  });

  it("节点创建要求至少有一个入口地址", () => {
    const data = formData({ name: "node-a", controller_url: "https://link42.example.com" });

    expect(validateFormData(data, nodeCreateFormRule, { endpointIps: [] })[0]?.message).toContain("入口地址");
    expect(validateFormData(data, nodeCreateFormRule, { endpointIps: ["203.0.113.10"] })).toEqual([]);
  });

  it("WireGuard IPv6 隧道地址要求 MTU 不小于 1280", () => {
    const data = managedWireGuardData({
      local_tunnel_ips: "fd42::1/64",
      peer_tunnel_ips: "fd42::2/64",
      mtu: "1200",
    });

    const issues = validateFormData(data, managedWireGuardFormRule, { middlewareType: "udp2raw", requirePeerNode: true });

    expect(issues).toContainEqual({ field: "mtu", message: "使用 IPv6 接口地址时，MTU 不能小于 1280" });
  });

  it("udp2raw 服务端在对端时要求对端 WireGuard 监听端口", () => {
    const data = managedWireGuardData({ peer_listen_port: "" });

    const issues = validateFormData(data, managedWireGuardFormRule, { middlewareType: "udp2raw", requirePeerNode: true });

    expect(issues).toContainEqual({
      field: "peer_listen_port",
      message: "对端监听端口为必填项",
    });
  });

  it("udp2raw 客户端监听端口不能与同机 WireGuard 端口相同", () => {
    const data = managedWireGuardData({ local_listen_port: "23001" });

    const issues = validateFormData(data, managedWireGuardFormRule, { middlewareType: "udp2raw", requirePeerNode: true });

    expect(issues.some((issue) => issue.message.includes("客户端本地监听端口不能与同机"))).toBe(true);
  });

  it("udp2raw UDP 模式拒绝服务端与 WireGuard 共用 UDP 端口", () => {
    const data = managedWireGuardData({
      udp2raw_raw_mode: "udp",
      udp2raw_server_listen_port: "51821",
    });

    const issues = validateFormData(data, managedWireGuardFormRule, { middlewareType: "udp2raw", requirePeerNode: true });

    expect(issues.some((issue) => issue.message.includes("UDP 模式下"))).toBe(true);
  });

  it("udp2raw ICMP 模式允许服务端会话值与 WireGuard 端口数字相同", () => {
    const data = managedWireGuardData({
      udp2raw_raw_mode: "icmp",
      udp2raw_server_listen_port: "51821",
    });

    const issues = validateFormData(data, managedWireGuardFormRule, { middlewareType: "udp2raw", requirePeerNode: true });

    expect(issues).toEqual([]);
  });

  it("GRE IPv4 填写 TTL 时要求启用 PMTU", () => {
    const data = formData({
      local_interface_name: "gre_a",
      peer_interface_name: "gre_b",
      local_outer_ip: "203.0.113.10",
      peer_outer_ip: "198.51.100.20",
      local_tunnel_ips: "10.42.0.1/30",
      peer_tunnel_ips: "10.42.0.2/30",
      mtu: "1476",
      ttl: "63",
      risk_accepted: "on",
    });

    const issues = validateFormData(data, managedGreFormRule, undefined);

    expect(issues).toContainEqual({ field: "pmtudisc", message: "填写 GRE TTL 时必须启用路径 MTU 探测" });
  });

  it("GRE 允许 Linux 接口名和带 zone 的 IPv6 链路本地地址", () => {
    const data = formData({
      local_interface_name: "gre-prod-a-b",
      peer_interface_name: "gre-prod-b-a",
      local_outer_ip: "fe80::1%ens19",
      peer_outer_ip: "fe80::2%ens19",
      local_tunnel_ips: "fd42::1/64",
      peer_tunnel_ips: "fd42::2/64",
      mtu: "1456",
      risk_accepted: "on",
    });

    expect(validateFormData(data, managedGreFormRule, undefined)).toEqual([]);
  });
});

/** 构造一份默认合法的受管 WireGuard + udp2raw 表单。 */
function managedWireGuardData(overrides: Record<string, string> = {}): FormData {
  return formData({
    peer_node_id: "2",
    local_interface_name: "wg_a",
    peer_interface_name: "wg_b",
    local_tunnel_ips: "10.42.0.1/32",
    peer_tunnel_ips: "10.42.0.2/32",
    local_endpoint_host: "203.0.113.10",
    peer_endpoint_host: "198.51.100.20",
    peer_listen_port: "51821",
    mtu: "1300",
    udp2raw_enabled: "on",
    udp2raw_server_side: "peer",
    udp2raw_server_connect_host: "198.51.100.20",
    udp2raw_server_listen_host: "0.0.0.0",
    udp2raw_server_listen_port: "23002",
    udp2raw_server_forward_host: "127.0.0.1",
    udp2raw_server_forward_port: "51821",
    udp2raw_client_listen_host: "127.0.0.1",
    udp2raw_client_listen_port: "23001",
    udp2raw_raw_mode: "faketcp",
    ...overrides,
  });
}

describe("部署前校验", () => {
  it("直连允许主控自动分配监听端口，单边映射独立生效，仍要求至少一个入口地址", () => {
    const data = formData({
      local_interface_name: "wg-a", peer_interface_name: "wg-b",
      local_tunnel_ips: "10.42.0.1/32", peer_tunnel_ips: "10.42.0.2/32",
      local_endpoint_host: "192.0.2.1", peer_endpoint_host: "edge.example.org",
    });
    const validate = () => validateFormData(data, managedWireGuardFormRule, {
      middlewareType: "none", requirePeerNode: false,
    });
    expect(validate()).toEqual([]);
    data.set("local_endpoint_host", "");
    expect(validate()).toEqual([]);
    data.set("peer_endpoint_port", "65001");
    expect(validate()).toEqual([]);
    data.set("peer_endpoint_port", "65536");
    expect(validate()[0].field).toBe("peer_endpoint_port");
    data.set("peer_endpoint_port", "");
    data.set("peer_endpoint_host", "");
    expect(validate()[0].field).toBe("local_endpoint_host");
  });

  it("拒绝不会被正确渲染的入口主机，接受带作用域的 IPv6", () => {
    const validate = (host: string) => validateFormData(
      managedWireGuardData({ local_endpoint_host: host }), managedWireGuardFormRule,
      { middlewareType: "none", requirePeerNode: true },
    ).filter(({ field }) => field === "local_endpoint_host");
    for (const value of ["[2001:db8::1]", "[fe80::1%eth0]", "name.tld.", "example-test", "192.0.2.1"]) {
      expect(validate(value)).toEqual([]);
    }
    for (const value of ["[2001:db8::1]:443", "host:1234", "[bad]", "host..tld", "192.0.2.500", "a".repeat(64)]) {
      expect(validate(value)).toHaveLength(1);
    }
  });

  it("mimic 只能选择目标 IP 和支持的链路类型", () => {
    const data = managedWireGuardData({
      mimic_local_bind_interface: "eth0", mimic_peer_bind_interface: "eth1",
      mimic_link_type: "other", peer_endpoint_host: "peer.example", local_listen_port: "51820",
    });
    const check = () => validateFormData(data, managedWireGuardFormRule, { middlewareType: "mimic", requirePeerNode: true });
    expect(check().map(({ field }) => field)).toEqual(expect.arrayContaining(["peer_endpoint_host", "mimic_link_type"]));
    data.set("peer_endpoint_host", "[2001:db8::2]");
    for (const kind of ["eth", "none"]) {
      data.set("mimic_link_type", kind);
      expect(check()).toEqual([]);
    }
  });

  it("共享密码以 UTF-8 字节计数，错误信息不回显输入", () => {
    const validate = (secret: string) => validateFormData(
      managedWireGuardData({ udp2raw_password: secret }), managedWireGuardFormRule,
      { middlewareType: "udp2raw", requirePeerNode: true },
    ).filter(({ field }) => field === "udp2raw_password");
    expect(validate("端".repeat(333))).toEqual([]);
    for (const secret of ["端".repeat(334), "a\u2028b", "a\x85b"]) {
      const issues = validate(secret);
      expect(issues).toHaveLength(1);
      expect(issues[0].message).not.toContain(secret);
    }
  });
});

it("GRE 的最低 MTU 按隧道内地址判断，单端只检查本站隧道地址", () => {
  const data = formData({
    mtu: "1200", local_tunnel_ips: "10.0.0.1/32", peer_tunnel_ips: "fd00::2/128",
    tunnel_ips: "10.0.0.1/32", outer_local_ip: "2001:db8::1", outer_remote_ip: "2001:db8::2",
  });
  const mtuIssue = (managed: boolean) => validateFormData(
    data, managed ? managedGreFormRule : manualGreFormRule, undefined,
  ).find(({ field }) => field === "mtu");
  expect(mtuIssue(true)?.message).toContain("1280");
  expect(mtuIssue(false)).toBeUndefined();
  data.set("tunnel_ips", "fd00::1/128");
  expect(mtuIssue(false)?.message).toContain("1280");
  data.set("mtu", "1280");
  expect(mtuIssue(true)).toBeUndefined();
  expect(mtuIssue(false)).toBeUndefined();
});
