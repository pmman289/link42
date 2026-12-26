import { describe, expect, it } from "vitest";
import { endpointOptionsFrom } from "../EndpointFields";
import { assertGreCapability, greOuterDefaults } from "../greForms";
import type { ConfigItem, ConnectionEndpointItem, NodeItem, PeerItem } from "../types";
import { canReplace, endpointMismatch, managedDraft, replacementOptions } from "./managedDraft";

function node(id: number): NodeItem {
  return {
    id, name: "n" + id, hostname: null, region: null, status: "online",
    management_ip: null, public_ip: null, endpoint_ips: ["192.0.2." + id], internal_ipv4s: [], topology_endpoint: null,
    github_proxy_url: null, topology_locked: false, topology_x: null, topology_y: null,
    agent_version: null, agent_protocol_version: null, agent_capabilities: ["gre"], agent_platform: {},
    agent_update_status: null, agent_last_error: null, middleware_install_status: null, last_seen_at: null,
  };
}

function config(id: number): ConfigItem {
  return {
    id, node_id: id, name: "wg" + id, tunnel_ips: [`10.0.0.${id}/32`], listen_port: 51000 + id,
    has_private_key: true, public_key: null, mtu: 1400, source: "imported", managed: false, enabled: true,
    table_name: null, dns: [], interface_custom_config: null, runtime_status: "running",
    primary_peer_endpoint_host: null, primary_peer_endpoint_port: null, primary_peer_allowed_ips: [],
    monitor_summary: null, warnings: [],
  };
}

function peer(id: number, other: number): PeerItem {
  return {
    id, interface_id: id, name: null, public_key: "public", has_preshared_key: true, allowed_ips: [`10.0.0.${other}/32`],
    endpoint_host: "192.0.2." + other, endpoint_port: 61000 + other, persistent_keepalive: 0,
    peer_custom_config: null, peer_node_id: null, peer_interface_id: null,
  };
}

const left = node(1);
const right = node(2);
const localImport = { config: config(1), peer: peer(1, 2) };
const peerImport = { config: config(2), peer: peer(2, 1) };

describe("受管链路导入", () => {
  it("从对端提取公网入口，保留实际监听端口、显式零间隔和空路由表", () => {
    const draft = managedDraft({ node: left, peerNode: right, localImport, peerImport });
    expect(draft.local).toMatchObject({ host: "192.0.2.1", port: 61001, config: { listen_port: 51001 }, allowed: "10.0.0.2/32" });
    expect(draft.peer).toMatchObject({ host: "192.0.2.2", port: 61002, config: { listen_port: 51002 }, allowed: "10.0.0.1/32" });
    expect(draft.keepalive).toBe(0);
    expect(draft.table).toBeNull();
    expect(draft.mtu).toBe(1400);
  });

  it("编辑使用已存入口，显式清空的地址和端口不从节点列表重新猜测", () => {
    const link = {
      local_interface: localImport.config, peer_interface: peerImport.config,
      local_peer: localImport.peer, peer_peer: peerImport.peer,
      local_endpoint_host: "edge.example.org", local_endpoint_port: 63001,
      peer_endpoint_host: null, peer_endpoint_port: null, middleware: null,
    };
    const draft = managedDraft({ node: left, peerNode: right, link });
    expect(draft.local).toMatchObject({ host: "edge.example.org", port: 63001 });
    expect(draft.peer).toMatchObject({ host: "", port: "" });
  });

  it("仅允许替换未接管的单对端导入项目", () => {
    const entry = localImport.config;
    expect(canReplace(entry)).toBe(true);
    expect(canReplace({ ...entry, source: "created" })).toBe(false);
    expect(canReplace({ ...entry, managed: true })).toBe(false);
    expect(canReplace({ ...entry, warnings: ["检测到多个 Peer，仅读取首个"] })).toBe(false);
  });

  it("地址核对与主控一致，兼容旧版 hostname 字段", () => {
    expect(endpointMismatch(localImport, right)).toBe(false);
    expect(endpointMismatch(localImport, { ...right, endpoint_ips: [], hostname: "192.0.2.2" })).toBe(false);
    expect(endpointMismatch(localImport, left)).toBe(true);
    expect(endpointMismatch({ peer: { ...localImport.peer, endpoint_host: null } }, right)).toBe(true);
    expect(endpointMismatch({}, right)).toBe(false);
  });

  it.each([
    ["2001:DB8:0:0::1", "[2001:db8::1]", true],
    ["[fe80:0::1%ethA]", "fe80::1%ethA", true],
    ["[fe80:0::1%ethA]", "fe80::1%etha", false],
    ["GATE.example.", "gate.EXAMPLE", true],
    ["192.0.2.1", "::ffff:192.0.2.1", false],
    ["::ffff:c000:201", "[::ffff:192.0.2.1]", true],
    ["192.0.2.1", "192.0.2.1.", false],
  ])("导入入口 %s 和 %s 的匹配与下拉去重一致", (registered, imported, matches) => {
    const item = { peer: { ...localImport.peer, endpoint_host: imported } };
    expect(endpointMismatch(item, { ...right, endpoint_ips: [registered] })).toBe(!matches);
    const options = endpointOptionsFrom(imported, [registered]);
    expect(options).toHaveLength(matches ? 1 : 2);
    expect(options[0]).toMatchObject({ value: imported, source: "imported" });
  });

  it("切换对端后，本端导入详情及列表摘要都不会把原 Peer 的设置重新预填", () => {
    const original = {
      config: {
        ...config(1), interface_custom_config: "PostUp = echo local", primary_peer_endpoint_host: "old.example",
        primary_peer_endpoint_port: 62000, primary_peer_allowed_ips: ["10.2.0.0/16"],
      },
      peer: { ...peer(1, 2), peer_custom_config: "Endpoint = old.example:62100" },
    };
    const draft = managedDraft({ node: left, localImport: original, peerNode: node(3), localImportPeerId: right.id });
    expect(draft.local.config?.interface_custom_config).toBe("PostUp = echo local");
    expect(draft.local.allowed).toEqual("");
    expect(draft.local.peer).toBeUndefined();
    expect(draft.peer).toMatchObject({ host: "192.0.2.3", port: "", imported: null });
    expect(draft.keepalive).toBe(25);
    expect(endpointMismatch(original, node(3))).toBe(true);
    const after = managedDraft({
      node: left, localImport: original, peerNode: node(3), localImportPeerId: right.id,
      peerImport: { config: config(3), peer: peer(3, 1) },
    });
    expect(after.local.allowed).toBe("10.0.0.3/32");
    expect(after.peer).toMatchObject({ host: "192.0.2.3", port: 51003 });
  });

  it("需要确认清理影响，入口不匹配时还须独立确认，普通新建绝不跳过地址校验", () => {
    const fields = new FormData();
    expect(() => replacementOptions(fields, 1, null, false)).toThrow(/对端配置/);
    expect(() => replacementOptions(fields, 1, 2, false)).toThrow(/监测历史/);
    fields.set("replace_confirmed", "on");
    expect(() => replacementOptions(fields, 1, 2, true)).toThrow(/入口地址/);
    fields.set("force_endpoint_mismatch", "on");
    expect(replacementOptions(fields, 1, 2, true)).toEqual({
      replace_local_interface_id: 1, replace_peer_interface_id: 2, force_endpoint_mismatch: true,
    });
    expect(replacementOptions(fields, null, null, true).force_endpoint_mismatch).toBe(false);
    expect(replacementOptions(fields, null, 2, false).force_endpoint_mismatch).toBe(false);
  });
});

function endpoint(local: string, remote: string): ConnectionEndpointItem {
  return {
    id: 1, endpoint_ref: "gre:1", node_id: 1, node_name: null, role: "local", interface_name: "gre-a",
    tunnel_ips: [], mtu: 1476, routes: [], runtime_status: "running", last_error: null, monitor_summary: null,
    protocol_config: { outer_local_ip: local, outer_remote_ip: remote },
  };
}

describe("GRE 外层映射", () => {
  it("以对向报文目的地址还原公网入口并单独保留两端绑定地址", () => {
    const local = endpoint("10.0.0.1", "203.0.113.2");
    const peer = endpoint("10.0.0.2", "203.0.113.1");
    expect(greOuterDefaults(local, peer)).toEqual({
      localAddress: "203.0.113.1", peerAddress: "203.0.113.2", local_bind_ip: "10.0.0.1", peer_bind_ip: "10.0.0.2",
      local_remote_ip: "", peer_remote_ip: "",
    });
    expect(greOuterDefaults(local, null)).toMatchObject({ localAddress: "10.0.0.1", peerAddress: "203.0.113.2" });
  });

  it("双方都支持 IPv6 外层时允许部署，离线或能力不足时阻断", () => {
    const v6 = { ...left, agent_capabilities: ["gre", "gre.ipv6.encaplimit"] };
    expect(() => assertGreCapability([v6, right], "2001:db8::1")).toThrow(/IPv6/);
    expect(() => assertGreCapability([{ ...v6, status: "offline" }], "192.0.2.1")).toThrow(/在线/);
    expect(() => assertGreCapability([v6], "2001:db8::1")).not.toThrow();
    expect(() => assertGreCapability([v6, right], "192.0.2.1")).not.toThrow();
  });
});
