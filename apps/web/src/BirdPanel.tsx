import { createContext, lazy, useContext, useEffect, useId, useMemo, useRef, useState } from "react";
import { Check, ChevronDown, ChevronRight, FileText, Folder, RefreshCw, Upload } from "lucide-react";
import { Tree, type NodeRendererProps } from "react-arborist";
import { AsyncPanel } from "./AsyncPanel";
import { acknowledgeSave, changedFiles, confirmedVersions, isBirdResource, type BirdDrafts } from "./birdDrafts";
import { formatPluginTaskError, formatUserError } from "./errors";
import type { AgentTaskStatus, BirdResource, BirdFileTreeNode, BirdTreeItem, Toast } from "./types";

const BirdCodeEditor = lazy(() => import("./BirdCodeEditor"));

type BirdAction = "list" | "read" | "validate" | "apply_many";
type Props = {
  available: boolean;
  theme: "dark" | "light";
  execute: (action: BirdAction, payload?: Record<string, unknown>) => Promise<AgentTaskStatus | undefined>;
  notify: (type: Toast["type"], text: string) => void;
  onDirtyChange: (dirty: boolean) => void;
  showError: (message: string) => void;
};

// 将扁平 BIRD 文件列表组织成树状文件管理结构。
function buildBirdFileTree(files: BirdResource[]): BirdTreeItem[] {
  const root: BirdFileTreeNode = { name: "/", path: "/", directories: new Map(), files: [] };
  for (const file of files) {
    const parts = file.path.split("/").filter(Boolean);
    const fileName = parts.pop() || file.name;
    let current = root;
    let currentPath = "";
    for (const part of parts) {
      currentPath = `${currentPath}/${part}`;
      let child = current.directories.get(part);
      if (!child) {
        child = { name: part, path: currentPath, directories: new Map(), files: [] };
        current.directories.set(part, child);
      }
      current = child;
    }
    current.files.push({ ...file, name: fileName });
  }
  return birdTreeNodeChildren(root);
}

// 递归生成单个 BIRD 目录节点下的子节点。
function birdTreeNodeChildren(node: BirdFileTreeNode): BirdTreeItem[] {
  const directories = Array.from(node.directories.values())
    .sort((left, right) => left.name.localeCompare(right.name))
    .map((directory) => ({
      id: directory.path,
      name: directory.name,
      path: directory.path,
      type: "directory" as const,
      children: birdTreeNodeChildren(directory),
    }));
  const files = [...node.files]
    .sort((left, right) => left.name.localeCompare(right.name))
    .map((file) => ({
      id: file.resource_key,
      name: file.name,
      path: file.path,
      type: "file" as const,
      resource: file,
    }));
  return [...directories, ...files];
}


/** 文件树、草稿和加载状态都属于当前节点的一次插件会话。 */
const TreeState = createContext({
  birdSelectedResource: "",
  birdOpeningResource: "",
  birdDrafts: {} as BirdDrafts,
  birdTreeLocked: false,
});

function initialDirectories(files: BirdResource[]) {
  const main = files.find((file) => file.is_main) ?? files[0];
  if (!main) return {};
  const directories = main.path.split("/").filter(Boolean).slice(0, -1);
  return Object.fromEntries(directories.map((_, i) => ["/" + directories.slice(0, i + 1).join("/"), true]));
}

// 渲染 BIRD 文件树中的目录或文件节点。
function BirdTreeRow({ node, style }: NodeRendererProps<BirdTreeItem>) {
  const { birdSelectedResource, birdOpeningResource, birdDrafts, birdTreeLocked } = useContext(TreeState);
  const item = node.data;
  const isFile = item.type === "file";
  const selected = isFile && item.resource?.resource_key === birdSelectedResource;
  const opening = isFile && item.resource?.resource_key === birdOpeningResource;
  const draft = isFile && item.resource ? birdDrafts[item.resource.resource_key] : null;
  const cached = Boolean(draft);
  const dirty = Boolean(draft && draft.content !== draft.originalContent);
  return (
    <div
      className={[
        "birdTreeNode",
        isFile ? "file" : "directory",
        selected ? "selected" : "",
        opening ? "loading" : "",
        dirty ? "dirty" : "",
        birdTreeLocked ? "locked" : "",
      ].filter(Boolean).join(" ")}
      style={style}
      aria-disabled={birdTreeLocked}
    >
      {isFile ? (
        <FileText size={15} />
      ) : node.isOpen ? (
        <ChevronDown size={15} />
      ) : (
        <ChevronRight size={15} />
      )}
      {!isFile && <Folder size={15} />}
      <span>
        <strong>{item.name}{dirty ? " *" : ""}</strong>
        {isFile && item.resource && (
          <small>
            {opening ? "打开中…" : `${item.path}${item.resource.is_main ? " / 主配置" : ""}${dirty ? " / 已修改" : cached ? " / 已缓存" : ""}`}
          </small>
        )}
      </span>
    </div>
  );
}

export default function BirdPanel({ available, theme, execute, notify, onDirtyChange, showError }: Props) {
  const scopeId = useId();
  const [partialList, setPartialList] = useState(false);
  const [birdResources, setBirdResources] = useState<BirdResource[]>([]);
  const [birdDrafts, setBirdDrafts] = useState<BirdDrafts>({});
  const [birdSelectedResource, setBirdSelectedResource] = useState("");
  const [birdOpeningResource, setBirdOpeningResource] = useState("");
  const [pending, setPending] = useState<BirdAction | null>(null);
  const running = useRef(false);
  const requestedList = useRef(false);
  const birdFileTree = useMemo(() => buildBirdFileTree(birdResources), [birdResources]);
  const selected = birdDrafts[birdSelectedResource];
  const changes = useMemo(() => changedFiles(birdDrafts), [birdDrafts]);
  const dirty = changes.length > 0;
  const birdTreeLocked = !!pending;
  const initialOpenState = useMemo(() => initialDirectories(birdResources), [birdResources]);
  const treeContainer = useRef<HTMLDivElement>(null);
  const [treeHeight, setTreeHeight] = useState(168);
  useEffect(() => {
    const container = treeContainer.current;
    if (!container) return;
    const observer = new ResizeObserver(([entry]) => setTreeHeight(Math.max(42, entry.contentRect.height)));
    observer.observe(container);
    return () => observer.disconnect();
  }, []);

  useEffect(() => onDirtyChange(dirty), [dirty, onDirtyChange]);
  useEffect(() => () => onDirtyChange(false), [onDirtyChange]);

  // 读取失败时保留已有草稿。首次挂载和 Agent 重连均可触发一次读取。
  useEffect(() => {
    if (!available) {
      requestedList.current = false;
    } else if (!requestedList.current && !birdResources.length && !dirty) {
      requestedList.current = true;
      void refreshTree();
    }
  }, [available]);

  async function run(action: BirdAction, payload?: Record<string, unknown>) {
    if (running.current || !available) return;
    running.current = true;
    setPending(action);
    try {
      const task = await execute(action, payload);
      return task?.status === "succeeded" ? task : undefined;
    } catch (error) {
      const message = formatUserError(error);
      if (message) showError(message);
      return undefined;
    } finally {
      setPending(null);
      running.current = false;
    }
  }

  async function refreshTree() {
    if (dirty && !window.confirm("刷新配置树会丢弃当前未保存的修改。确认继续？")) return;
    const task = await run("list");
    if (!task) return;
    const files = task.result?.files;
    if (!Array.isArray(files) || !files.every(isBirdResource)) {
      showError("配置树响应不完整，已保留当前草稿。");
      return;
    }
    const partial = task.result?.partial === true;
    if (partial && dirty) {
      showError("节点返回的配置树不完整，已保留当前草稿。");
      return;
    }
    setPartialList(partial);
    setBirdResources(files);
    setBirdDrafts({});
    setBirdSelectedResource("");
  }

  async function openFile(key: string) {
    if (birdTreeLocked) return;
    if (birdDrafts[key]) {
      setBirdSelectedResource(key);
      return;
    }
    setBirdOpeningResource(key);
    try {
      const task = await run("read", { resource_key: key });
      if (!task) return;
      const resource = task.result;
      const content = resource?.content;
      if (!isBirdResource(resource) || resource.resource_key !== key || typeof content !== "string") {
        showError("未能读取完整的配置文件和版本信息，请刷新配置树后重试。");
        return;
      }
      setBirdDrafts((current) => ({
        ...current,
        [key]: { resource, content, originalContent: content, sha256: resource.sha256 },
      }));
      setBirdSelectedResource(key);
    } finally {
      setBirdOpeningResource("");
    }
  }

  async function validate() {
    if (!selected) return;
    const task = await run("validate", { resource_key: birdSelectedResource, content: selected.content });
    if (!task) return;
    const scope = `本次只提交了 ${selected.resource.name}，其他文件使用节点上的版本。`;
    if (task.result?.valid === true) notify("success", `BIRD 配置校验通过。${scope}`);
    else showError(formatPluginTaskError(task, `BIRD 配置校验未通过。${scope}`));
  }

  async function save() {
    if (!available || running.current) return;
    if (!dirty) {
      notify("info", "配置内容没有变化。");
      return;
    }
    if (!window.confirm(`确认保存 ${changes.length} 个 BIRD 配置文件的变更，并执行 birdc configure 刷新配置？`)) return;
    const task = await run("apply_many", { files: changes, reload: true });
    if (!task) return;
    if (task.result?.applied !== true) {
      showError(formatPluginTaskError(task, "BIRD 配置未应用"));
      return;
    }
    const versions = confirmedVersions(changes, task.result.files);
    setBirdDrafts((current) => acknowledgeSave(current, changes, versions));
    if (versions.size !== changes.length) {
      showError("节点未返回全部文件的新版本。已保留未确认的修改，请先核对节点内容。");
      return;
    }
    notify("success", `已保存 ${changes.length} 个 BIRD 配置文件，并已执行 birdc configure。`);
  }

  return (
    <div className="nodePluginBird">
      <div className="actionRow birdActions">
        <button type="button" className="secondary" disabled={!available || !!pending} onClick={() => void refreshTree()}>
          <RefreshCw className={pending === "list" ? "spinning" : undefined} size={16} /> {pending === "list" ? "读取中" : "刷新配置树"}
        </button>
        <button type="button" className="secondary" aria-describedby={scopeId} disabled={!available || !selected || !!pending} onClick={() => void validate()}>
          <Check size={16} /> {pending === "validate" ? "校验中" : "校验"}
        </button>
        <button type="button" aria-describedby={scopeId} disabled={!available || !dirty || !!pending} onClick={() => void save()}>
          <Upload size={16} /> {pending === "apply_many" ? "保存中" : `保存并刷新${dirty ? ` (${changes.length})` : ""}`}
        </button>
      </div>
      <small id={scopeId}>校验只提交当前文件，其他文件使用节点上的版本。保存并刷新会提交所有已修改的文件。</small>
      {partialList && <small role="status">配置树不完整，部分文件无法读取或超过上报限制。</small>}
      <div className="birdEditor">
        <aside className="birdFileManager" aria-label="BIRD 配置文件">
          <div className="birdFileManagerHeader">
            <strong>配置文件</strong>
            <small>{birdResources.length} 个</small>
          </div>
          <div ref={treeContainer} className="birdFileTree">
            {pending === "list" ? (
              <div className="empty">正在读取配置树...</div>
            ) : birdResources.length === 0 ? (
              <div className="empty">未发现可编辑的 BIRD 配置文件。</div>
            ) : (
              <TreeState.Provider value={{ birdSelectedResource, birdOpeningResource, birdDrafts, birdTreeLocked }}>
                <Tree<BirdTreeItem>
                  aria-label="BIRD 配置文件树"
                  data={birdFileTree}
                  idAccessor="id"
                  childrenAccessor="children"
                  rowHeight={42}
                  height={treeHeight}
                  width="100%"
                  indent={18}
                  openByDefault={false}
                  initialOpenState={initialOpenState}
                  selection={birdSelectedResource}
                  onActivate={(node) => {
                    if (birdTreeLocked) return;
                    if (node.data.resource) void openFile(node.data.resource.resource_key);
                    else node.toggle();
                  }}
                  disableDrag
                  disableDrop
                  disableEdit
                  disableMultiSelection
                >
                  {BirdTreeRow}
                </Tree>
              </TreeState.Provider>
            )}
          </div>
        </aside>

        <section className="birdEditorPane">
          {selected ? (
            <AsyncPanel name="配置编辑器">
              <BirdCodeEditor
                resource={birdSelectedResource}
                content={selected.content}
                theme={theme}
                editable={available && selected.resource.editable && (!pending || pending === "apply_many")}
                onSave={() => void save()}
                onChange={(content) => setBirdDrafts((current) => {
                  const draft = current[birdSelectedResource];
                  if (!draft || draft.content === content) return current;
                  return { ...current, [birdSelectedResource]: { ...draft, content } };
                })}
              />
            </AsyncPanel>
          ) : (
            <div className="empty birdSelectHint">选择一个配置文件以查看或编辑内容。</div>
          )}
        </section>
      </div>
    </div>
  );
}
