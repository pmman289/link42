import { lazy, Suspense, useContext } from "react";
import { Plus, X } from "lucide-react";
import { FieldLabelContext } from "./Fields";
import { endpointIdentity, isIpAddress } from "./formRules";
import { splitList } from "./formValues";
import { nodeEndpointOptions } from "./nodeForms";
import type { NodeItem } from "./types";

export type EndpointOption = {
  value: string;
  label: string;
  source: "imported" | "node" | "current";
};

// 去除重复 Endpoint 选项，保留优先级最高的来源。
function uniqueEndpointOptions(options: EndpointOption[]): EndpointOption[] {
  // 同一个 host 只保留第一次出现的来源，确保原始导入 Endpoint 优先展示。
  const seen = new Set<string>();
  return options.filter((option) => {
    const value = endpointIdentity(option.value);
    if (!value || seen.has(value)) return false;
    seen.add(value);
    return true;
  });
}

// 从导入地址、节点地址和当前值构造 Endpoint 下拉选项。
export function endpointOptionsFrom(
  importedHost: string | null | undefined,
  nodeHosts: string[],
  currentHost?: string | null,
): EndpointOption[] {
  return uniqueEndpointOptions([
    ...(importedHost ? [{ value: importedHost, label: importedHost, source: "imported" as const }] : []),
    ...(currentHost ? [{ value: currentHost, label: currentHost, source: "current" as const }] : []),
    ...nodeHosts.map((host) => ({ value: host, label: host, source: "node" as const })),
  ]);
}

// 从节点地址中提取可作为 GRE 外层地址的 IPv4/IPv6 选项。
export function greOuterIpOptionsFromNode(node: NodeItem | null, currentHost?: string | null): EndpointOption[] {
  const nodeHosts = node ? nodeEndpointOptions(node).filter(isIpAddress) : [];
  const current = currentHost && isIpAddress(currentHost) ? currentHost : null;
  return endpointOptionsFrom(null, nodeHosts, current);
}

// 渲染可增删的入口地址列表输入。
export function EndpointListInput({
  value,
  onChange,
  placeholder,
  onDuplicate,
  disabled = false,
  draft,
  setDraft,
}: {
  draft: string;
  setDraft: (value: string) => void;
  value: string[];
  onChange: (value: string[]) => void;
  placeholder?: string;
  onDuplicate?: (endpoint: string) => void;
  disabled?: boolean;
}) {
  // 将草稿输入追加到入口地址列表。
  function addDraft() {
    const additions = splitList(draft);
    if (additions.length === 0) return;
    const existing = new Set(value.map((item) => item.trim()).filter(Boolean));
    const next = [...value];
    let duplicate = "";
    for (const endpoint of additions) {
      if (existing.has(endpoint)) {
        duplicate ||= endpoint;
        continue;
      }
      existing.add(endpoint);
      next.push(endpoint);
    }
    if (duplicate) {
      onDuplicate?.(duplicate);
    }
    if (next.length !== value.length) {
      onChange(next);
      setDraft("");
    }
  }

  // 按索引移除入口地址。
  function removeEndpoint(index: number) {
    onChange(value.filter((_, itemIndex) => itemIndex !== index));
  }

  // 更新指定索引处的入口地址。
  function updateEndpoint(index: number, endpoint: string) {
    onChange(value.map((item, itemIndex) => itemIndex === index ? endpoint : item));
  }

  return (
    <div className="endpointListInput">
      <div className="endpointListRow endpointListDraft">
        <input
          name="endpoint_ip_draft"
          disabled={disabled}
          value={draft}
          onChange={(event) => setDraft(event.currentTarget.value)}
          onKeyDown={(event) => {
            if (event.nativeEvent.isComposing || event.key !== "Enter") return;
            event.preventDefault();
            addDraft();
          }}
          placeholder={placeholder}
          aria-label="新增入口地址"
        />
        <button type="button" className="endpointListButton endpointListAddButton" onClick={addDraft} disabled={disabled || !draft.trim()} title="添加入口地址">
          <Plus size={16} />
        </button>
      </div>
      <div className="endpointListRows">
        {value.length === 0 ? (
          <div className="endpointListEmpty">尚未添加入口地址</div>
        ) : value.map((endpoint, index) => (
          <div className="endpointListRow" key={index}>
            <input
              value={endpoint}
              disabled={disabled}
              onChange={(event) => updateEndpoint(index, event.currentTarget.value)}
              placeholder={placeholder}
              aria-label={`入口地址 ${index + 1}`}
            />
            <button type="button" disabled={disabled} className="endpointListButton endpointListRemoveButton" onClick={(event) => {
              removeEndpoint(index);
              event.currentTarget.form?.dispatchEvent(new Event("change", { bubbles: true }));
            }} title="移除入口地址">
              <X size={15} />
            </button>
          </div>
        ))}
      </div>
    </div>
  );
}

export type EndpointProps = {
  name: string;
  defaultValue: string;
  placeholder: string;
  options: EndpointOption[];
  disabled?: boolean;
  locked?: boolean;
  retainDraft?: boolean;
};

/** 资源尚未下载时保留表单值，加载失败也可使用普通输入框完成操作。 */
function PlainEndpoint({ name, defaultValue, placeholder, disabled, locked, loading = false }: EndpointProps & { loading?: boolean }) {
  const label = useContext(FieldLabelContext);
  return <input
    name={name}
    defaultValue={defaultValue}
    aria-labelledby={label?.labelId}
    aria-describedby={label?.hintId}
    aria-label={label ? undefined : placeholder}
    readOnly={locked || loading}
    disabled={disabled}
    placeholder={loading ? "正在加载地址选项…" : placeholder}
  />;
}

const EndpointPicker = lazy(() => import("./EndpointPicker").catch(() => ({ default: PlainEndpoint })));

export function EndpointSelect(props: EndpointProps) {
  return (
    <Suspense fallback={<PlainEndpoint {...props} loading />}>
      <EndpointPicker {...props} />
    </Suspense>
  );
}
