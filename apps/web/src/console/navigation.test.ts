import { expect, it } from "vitest";
import { readRoute, routeAnchor } from "./navigation";

it("所有工作区和节点详情均能直接访问，写入链接时仅保留视图和节点 ID", () => {
  for (const view of ["overview", "nodes", "links", "tasks"] as const) {
    expect(readRoute(routeAnchor({ view, nodeId: null }))).toEqual({ view, nodeId: null });
  }
  expect(readRoute("#/nodes/129")).toEqual({ view: "nodes", nodeId: 129 });
  expect(routeAnchor({ view: "nodes", nodeId: 129 })).toBe("#nodes/129");
  expect(routeAnchor({ view: "links", nodeId: 129 })).toBe("#links");
});

it("拒绝不安全整数、附加参数、其他 URL 和不认识的锚点", () => {
  for (const hash of ["", "#unknown", "#nodes/-3", "#nodes/0", "#nodes/3?secret=example", "#nodes/1.5",
    "#nodes/9007199254740992", "#nodes/2/extra", "#https://example.net"]) {
    expect(readRoute(hash)).toEqual({ view: "overview", nodeId: null });
  }
});
