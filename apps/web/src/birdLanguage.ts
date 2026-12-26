import { completeFromList, ifNotIn } from "@codemirror/autocomplete";
import {
  foldService, HighlightStyle, LanguageSupport, matchBrackets, StreamLanguage, syntaxHighlighting, syntaxTree,
} from "@codemirror/language";
import { tags } from "@lezer/highlight";

const keywords = new Set([
  "accept", "all", "area", "as", "authentication", "case", "channel", "debug", "default", "define",
  "description", "disabled", "else", "export", "filter", "for", "from", "function", "gateway", "id",
  "if", "import", "in", "include", "interface", "local", "log", "multihop", "neighbor", "net", "none",
  "password", "preference", "print", "protocol", "reject", "return", "route", "router", "source",
  "table", "template", "then", "via", "where",
]);
const types = new Set([
  "babel", "bfd", "bgp", "bool", "device", "direct", "int", "ip", "ipv4", "ipv6", "kernel", "ospf",
  "pipe", "prefix", "rip", "roa4", "roa6", "rpki", "set", "static", "string",
]);

// 这里只识别地址、前缀和配置词法。配置是否有效由节点上的 BIRD 校验。
const address = /^(?:[\da-f]{0,4}:[\da-f]{0,4}:[\da-f:.]*|\d{1,3}(?:\.\d{1,3}){3})(?:\/\d+)?/i;
const language = StreamLanguage.define<{ comment: boolean; depth: number }>({
  name: "bird",
  startState: () => ({ comment: false, depth: 0 }),
  mergeTokens: false,
  token(stream, state) {
    if (state.comment || stream.match("/*")) {
      state.comment = !stream.skipTo("*/");
      if (state.comment) stream.skipToEnd();
      else stream.match("*/");
      return "comment";
    }
    if (stream.eatSpace()) return null;
    if (stream.eat("#")) {
      stream.skipToEnd();
      return "comment";
    }
    if (stream.match(/^"(?:[^"\\]|\\.)*"?/)) return "string";
    if (stream.match(/^'(?:[^'\\]|\\.)*'?/)) return "variableName.special";
    if (stream.match(address) || stream.match(/^(?:0x[\da-f]+|\d+)/i)) return "number";
    if (stream.match(/^[a-z_]\w*/i)) {
      const word = stream.current().toLowerCase();
      if (keywords.has(word)) return "keyword";
      return types.has(word) ? "typeName" : "variableName";
    }
    const ch = stream.next();
    if (ch === "{") state.depth++;
    else if (ch === "}") state.depth = Math.max(0, state.depth - 1);
    else return null;
    return "brace";
  },
  indent(state, after, context) {
    if (state.comment) return null;
    return context.unit * Math.max(0, state.depth - (after.startsWith("}") ? 1 : 0));
  },
  languageData: {
    commentTokens: { line: "#", block: { open: "/*", close: "*/" } },
    indentOnInput: /^\s*}/,
    autocomplete: ifNotIn(["comment", "string", "variableName.special", "number"], completeFromList([
      ...Array.from(keywords, (label) => ({ label, type: "keyword" })),
      ...Array.from(types, (label) => ({ label, type: "type" })),
    ])),
  },
});

// 只折叠配置块。注释、字符串和引号内的符号不会参与括号匹配。
const foldBlocks = foldService.of((state, from, to) => {
  const openings: number[] = [];
  syntaxTree(state).iterate({ from, to, enter(node) {
    if (node.name !== "brace") return;
    if (state.sliceDoc(node.from, node.to) === "{") openings.push(node.from);
    else openings.pop();
  } });
  if (!openings.length) return null;
  const pair = matchBrackets(state, openings[0], 1, { brackets: "{}" });
  return pair?.matched && pair.end && pair.end.from > to ? { from: pair.start.to, to: pair.end.from } : null;
});

const colors = HighlightStyle.define([
  { tag: tags.keyword, color: "var(--accent)", fontWeight: "600" },
  { tag: tags.typeName, color: "var(--info)", fontWeight: "600" },
  { tag: tags.number, color: "var(--info)" },
  { tag: [tags.string, tags.special(tags.variableName)], color: "var(--warning)" },
  { tag: tags.comment, color: "var(--muted-strong)", fontStyle: "italic" },
]);

export const birdLanguage = new LanguageSupport(language, [foldBlocks, syntaxHighlighting(colors)]);
