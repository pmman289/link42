import { CompletionContext, type CompletionSource } from "@codemirror/autocomplete";
import { foldable, getIndentation, syntaxTree } from "@codemirror/language";
import { EditorState } from "@uiw/react-codemirror";
import { describe, expect, it } from "vitest";
import { birdLanguage } from "./birdLanguage";

function editor(doc: string) {
  return EditorState.create({ doc, extensions: [birdLanguage] });
}

function tokens(doc: string) {
  const state = editor(doc);
  const result: [string, string][] = [];
  syntaxTree(state).iterate({ enter(node) {
    if (!node.type.isTop) result.push([node.name, state.sliceDoc(node.from, node.to)]);
  } });
  return result;
}

describe("BIRD 配置编辑", () => {
  it("按完整地址识别 IPv6、IPv4、缺省前缀和 AS 编号，保留标识符", () => {
    expect(tokens("protocol bgp peer1 { neighbor 2001:db8:42::2 as 64512; }")).toEqual([
      ["keyword", "protocol"], ["typeName", "bgp"], ["variableName", "peer1"], ["brace", "{"],
      ["keyword", "neighbor"], ["number", "2001:db8:42::2"], ["keyword", "as"], ["number", "64512"],
      ["brace", "}"],
    ]);
    const prefixes = ["::/0", "2001:db8:42::/48", "fd42::1/128", "::ffff:192.0.2.1", "192.0.2.0/24"];
    expect(tokens(prefixes.join(", "))).toEqual(prefixes.map((prefix) => ["number", prefix]));
  });

  it("字符串和引号内的符号不触发注释，跨行注释在结束后恢复解析", () => {
    const quoted = '"edge \\"#1\\" /* } */"';
    const symbol = "'peer-1 # {'";
    expect(tokens(quoted + " " + symbol + " # comment\n/* block\n} */ accept;")).toEqual([
      ["string", quoted], ["variableName.special", symbol], ["comment", "# comment"],
      ["comment", "/* block"], ["comment", "} */"], ["keyword", "accept"],
    ]);
    expect(tokens('"editing #')).toEqual([["string", '"editing #']]);
  });

  it("嵌套块的缩进和折叠忽略注释及引号内的大括号", () => {
    const state = editor([
      "protocol bgp 'edge{' { # }",
      "  description \"}\";",
      "  ipv6 {",
      "    import all; /* } */",
      "  };",
      "}",
    ].join("\n"));
    const line = (number: number) => state.doc.line(number);
    expect(getIndentation(state, line(4).from)).toBe(4);
    expect(getIndentation(state, line(5).from)).toBe(2);
    expect(getIndentation(state, line(6).from)).toBe(0);
    expect(foldable(state, 0, line(1).to)).toEqual({
      from: line(1).text.lastIndexOf("{") + 1, to: line(6).from,
    });
    expect(foldable(state, line(3).from, line(3).to)).toEqual({ from: line(3).to, to: line(5).from + 2 });
    expect(foldable(state, line(2).from, line(2).to)).toBeNull();
  });

  it("补全 BIRD 指令，编辑注释、引号或地址时不打扰输入", async () => {
    async function complete(doc: string) {
      const state = editor(doc);
      const [source] = state.languageDataAt<CompletionSource>("autocomplete", doc.length);
      const result = await source(new CompletionContext(state, doc.length, true));
      return result?.options.map(({ label }) => label) ?? [];
    }
    expect(await complete("pro")).toContain("protocol");
    for (const text of ["# pro", "/* pro", '"pro', "'pro", "2001:db8::1"]) {
      expect(await complete(text)).toEqual([]);
    }
  });
});
