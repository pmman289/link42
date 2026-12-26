import { useMemo, useState, type KeyboardEvent } from "react";
import CodeMirror from "@uiw/react-codemirror";
import { EditorView } from "@codemirror/view";
import { FileCode2 } from "lucide-react";
import { birdLanguage } from "./birdLanguage";

type EditorProps = {
  resource: string;
  content: string;
  editable: boolean;
  theme: "light" | "dark";
  onChange: (content: string) => void;
  onSave: () => void;
};

function editorTheme(dark: boolean) {
  return EditorView.theme({
    "&": { color: "var(--text)", backgroundColor: "var(--surface-solid)" },
    ".cm-content": { caretColor: "var(--text-strong)" },
    ".cm-cursor, .cm-dropCursor": { borderLeftColor: "var(--text-strong)" },
    "&.cm-focused": { outline: "2px solid var(--accent)", outlineOffset: "-2px" },
  }, { dark });
}

const themes = { light: editorTheme(false), dark: editorTheme(true) };

export default function BirdCodeEditor({ resource, content, editable, theme, onChange, onSave }: EditorProps) {
  const [birdEditorSyntax, setBirdEditorSyntax] = useState<"bird" | "plain">("bird");
  const [birdEditorLineNumbers, setBirdEditorLineNumbers] = useState(true);
  const [birdEditorLineWrapping, setBirdEditorLineWrapping] = useState(true);
  const [birdEditorFoldGutter, setBirdEditorFoldGutter] = useState(true);
  const [birdEditorAutocompletion, setBirdEditorAutocompletion] = useState(true);
  const birdEditorExtensions = useMemo(
    () => [
      EditorView.contentAttributes.of({ "aria-label": "配置内容" }),
      ...(birdEditorLineWrapping ? [EditorView.lineWrapping] : []),
      ...(birdEditorSyntax === "bird" ? [birdLanguage] : []),
    ],
    [birdEditorSyntax, birdEditorLineWrapping],
  );

  function handleKeyDown(event: KeyboardEvent<HTMLDivElement>) {
    if (event.key.toLowerCase() !== "s" || (!event.ctrlKey && !event.metaKey) || event.altKey) return;
    event.preventDefault();
    event.stopPropagation();
    if (!event.repeat && !event.nativeEvent.isComposing && editable) onSave();
  }

  return (
    <>
      <div className="birdEditorToolbar">
        <strong className="birdPath" title={resource}><FileCode2 size={16} /><span><bdi dir="ltr">{resource}</bdi></span></strong>
        <label>
          <span className="srOnly">语言模式</span>
          <select value={birdEditorSyntax} onChange={(event) => setBirdEditorSyntax(event.currentTarget.value as "bird" | "plain")}>
            <option value="bird">BIRD 配置</option>
            <option value="plain">纯文本</option>
          </select>
        </label>
        <label>
          <input type="checkbox" checked={birdEditorLineNumbers} onChange={(event) => setBirdEditorLineNumbers(event.currentTarget.checked)} />
          <span>行号</span>
        </label>
        <label>
          <input type="checkbox" checked={birdEditorLineWrapping} onChange={(event) => setBirdEditorLineWrapping(event.currentTarget.checked)} />
          <span>折行</span>
        </label>
        <label>
          <input type="checkbox" checked={birdEditorFoldGutter} onChange={(event) => setBirdEditorFoldGutter(event.currentTarget.checked)} />
          <span>折叠</span>
        </label>
        <label>
          <input type="checkbox" checked={birdEditorAutocompletion} onChange={(event) => setBirdEditorAutocompletion(event.currentTarget.checked)} />
          <span>补全</span>
        </label>
      </div>
      <div className="birdEditorBody" onKeyDownCapture={handleKeyDown}>
        <CodeMirror
          key={resource}
          className="birdConfigEditor"
          value={content}
          height="100%"
          basicSetup={{
            lineNumbers: birdEditorLineNumbers,
            highlightActiveLine: true,
            highlightActiveLineGutter: true,
            foldGutter: birdEditorFoldGutter,
            autocompletion: birdEditorAutocompletion,
            bracketMatching: true,
            closeBrackets: true,
            searchKeymap: true,
          }}
          extensions={birdEditorExtensions}
          theme={themes[theme]}
          indentWithTab
          editable={editable}
          readOnly={!editable}
          onChange={onChange}
        />
      </div>
    </>
  );
}
