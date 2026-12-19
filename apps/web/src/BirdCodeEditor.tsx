import { useMemo, useState, type KeyboardEvent } from "react";
import CodeMirror from "@uiw/react-codemirror";
import { indentWithTab } from "@codemirror/commands";
import { StreamLanguage } from "@codemirror/language";
import { nginx } from "@codemirror/legacy-modes/mode/nginx";
import { EditorView, keymap } from "@codemirror/view";
import { FileCode2 } from "lucide-react";

type EditorProps = {
  resource: string;
  content: string;
  editable: boolean;
  theme: "light" | "dark";
  onChange: (content: string) => void;
  onSave: () => void;
};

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
      ...(birdEditorSyntax === "bird" ? [StreamLanguage.define(nginx)] : []),
      keymap.of([
        indentWithTab,
      ]),
    ],
    [birdEditorSyntax, birdEditorLineWrapping],
  );

  function handleKeyDown(event: KeyboardEvent<HTMLDivElement>) {
    if (event.key.toLowerCase() !== "s" || (!event.ctrlKey && !event.metaKey) || event.altKey) return;
    event.preventDefault();
    event.stopPropagation();
    if (!event.repeat && editable) onSave();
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
          theme={theme}
          editable={editable}
          onChange={onChange}
        />
      </div>
    </>
  );
}
