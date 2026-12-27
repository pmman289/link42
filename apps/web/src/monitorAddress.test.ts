import { describe, expect, it } from "vitest";
import { suggestedIp } from "./monitorTarget";
import type { ConnectionEndpointItem, ConnectionItem } from "./types";

function link(protocol = "wireguard") {
  const end = (id: number, name: string): ConnectionEndpointItem => ({
    id, endpoint_ref: `${protocol}:${id}`, node_id: id, node_name: null, role: id === 1 ? "local" : "peer",
    interface_name: name, tunnel_ips: [`10.0.0.${id}/30`, `fe80::${id}/64`], mtu: 1420,
    routes: [], runtime_status: "running", protocol_config: {}, last_error: null, monitor_summary: null,
  });
  const a = end(1, "to-b");
  const b = end(2, "to-a");
  const connection: ConnectionItem = {
    id: 1, connection_ref: `${protocol}:1`, protocol_type: protocol, protocol_label: protocol, name: "ab",
    source: "created", managed: true, status: "running", endpoints: [a, b], warnings: [],
  };
  return { a, b, connection };
}

describe("新建监测的对端地址", () => {
  it.each(["wireguard", "gre"])("%s 双栈多地址按探测方向选择对端和本端设备", (type) => {
    const { a, b, connection } = link(type);
    a.routes = ["0.0.0.0/0", "::/0"];
    b.routes = ["fe80::/10"];
    expect(suggestedIp(connection, a.endpoint_ref)).toBe("fe80::2%to-b");
    expect(suggestedIp(connection, b.endpoint_ref)).toBe("fe80::1%to-a");
    expect(b.tunnel_ips).toEqual(["10.0.0.2/30", "fe80::2/64"]);
  });

  it("规范化 IPv6，覆盖对端作用域，排除本机同址、未指定地址和组播", () => {
    const { a, b, connection } = link("gre");
    b.tunnel_ips = ["::/128", "ff02::1/128", "FE80:0:0:0:0:0:0:1/64", "10.0.0.2/30", "FEBF::2%other/64"];
    expect(suggestedIp(connection, a.endpoint_ref)).toBe("febf::2%to-b");
    b.tunnel_ips[4] = "fec0::2/64";
    expect(suggestedIp(connection, a.endpoint_ref)).toBe("10.0.0.2");
  });

  it("按本端 AllowedIPs 判断可用地址，不能把经对端的其他主机当成对端", () => {
    const { a, b, connection } = link();
    a.routes = ["fe80::4/126", "10.0.0.2/32", "fe80::ff/128"];
    expect(suggestedIp(connection, a.endpoint_ref)).toBe("10.0.0.2");
    a.routes.push("fe80::2/127");
    expect(suggestedIp(connection, a.endpoint_ref)).toBe("fe80::2%to-b");
    a.routes = ["192.0.2.2/32"];
    expect(suggestedIp(connection, a.endpoint_ref)).toBe("");
    b.tunnel_ips = ["169.254.4.2/30", "fe80::2/64"];
    a.routes = ["169.254.0.0/16"];
    expect(suggestedIp(connection, a.endpoint_ref)).toBe("169.254.4.2");
  });

  it("历史裸地址同样优先选链路本地地址，IPv4 不添加接口后缀", () => {
    const { a, b, connection } = link("gre");
    b.tunnel_ips = ["10.0.0.2", "169.254.4.2", "fe80::9"];
    expect(suggestedIp(connection, a.endpoint_ref)).toBe("fe80::9%to-b");
    b.tunnel_ips.pop();
    expect(suggestedIp(connection, a.endpoint_ref)).toBe("169.254.4.2");
    b.tunnel_ips = [];
    a.routes = ["192.0.2.3/32"];
    expect(suggestedIp(connection, a.endpoint_ref)).toBe("");
  });

  it.each([["192.0.2.1", "gre4"], ["2001:db8::1", "gre6"]])("手动 GRE 使用 OpenWrt 的实际设备，外层为 %s", (outer, prefix) => {
    const { a, connection } = link("gre");
    connection.endpoints = [a];
    a.protocol_config = {
      peer_tunnel_ips: ["10.0.0.2/30", "fe80::9/64"], outer_local_ip: outer, outer_remote_ip: "fe80::a%wan",
    };
    expect(suggestedIp(connection, a.endpoint_ref, "openwrt-uci")).toBe(`fe80::9%${prefix}-to-b`);
    expect(suggestedIp(connection, a.endpoint_ref, "systemd")).toBe("fe80::9%to-b");
    a.interface_name = "longdevname";
    expect(suggestedIp(connection, a.endpoint_ref, "openwrt-uci")).toBe("10.0.0.2");
  });

  it("单端 WireGuard 仅从主机路由推断，不能取默认路由、前缀、本端地址或损坏数据", () => {
    const { a, connection } = link();
    connection.endpoints = [a];
    a.routes = ["::/0", "fe80::/64", "0.0.0.0/0", "fe80::1/128", "fe80::7/128/bad", "invalid"];
    expect(suggestedIp(connection, a.endpoint_ref)).toBe("");
    a.routes.push("10.0.0.2/32", "fe80::3/128");
    expect(suggestedIp(connection, a.endpoint_ref, "openwrt-uci")).toBe("fe80::3%to-b");
    a.interface_name = "..";
    expect(suggestedIp(connection, a.endpoint_ref)).toBe("10.0.0.2");
  });
});
