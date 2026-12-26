import { useContext, useEffect, useMemo, useRef, useState } from "react";
import CreatableSelect from "react-select/creatable";
import type { SingleValue, StylesConfig } from "react-select";
import type { EndpointOption, EndpointProps } from "./EndpointFields";
import { FieldLabelContext } from "./Fields";

const endpointSelectStyles: StylesConfig<EndpointOption, false> = {
  menuPortal: (base) => ({ ...base, zIndex: 80 }),
};

// 返回 Endpoint 选项来源标签。
function endpointSourceLabel(source: EndpointOption["source"]) {
  if (source === "imported") return "原始入口";
  if (source === "current") return "当前配置";
  return source === "node" ? "节点地址" : "手动输入";
}

// 渲染可从候选地址选择也可手动输入的 Endpoint 控件。
export default function EndpointPicker({
  name,
  defaultValue,
  placeholder,
  options,
  disabled = false,
  locked = false,
  retainDraft = false,
}: EndpointProps) {
  const fieldLabel = useContext(FieldLabelContext);
  const field = useRef<HTMLInputElement>(null);
  const [custom, setValue] = useState<string | null>(null);
  const value = custom ?? defaultValue;
  const [inputValue, setInputValue] = useState("");
  const selectedOption = useMemo<EndpointOption | null>(() => {
    if (!value) return null;
    return options.find((option) => option.value === value) || {
      value,
      label: "手动输入",
      source: "current",
    };
  }, [options, value]);

  useEffect(() => {
    // 导入明细可能晚于手动输入到达。由父表单按选中的节点和接口隔离草稿。
    if (retainDraft) return;
    setValue(null);
    setInputValue("");
  }, [defaultValue, retainDraft]);

  // 处理下拉选项变更。
  function handleChange(option: SingleValue<EndpointOption>) {
    setValue(option?.value || "");
    setInputValue("");
    field.current?.dispatchEvent(new Event("change", { bubbles: true }));
  }

  // 处理用户创建新的 Endpoint 值。
  function handleCreate(inputValue: string) {
    setValue(inputValue.trim());
    setInputValue("");
    field.current?.dispatchEvent(new Event("change", { bubbles: true }));
  }

  // 失焦时提交仍停留在输入框里的手动值。
  function commitInputValue() {
    const cleaned = inputValue.trim();
    if (cleaned) {
      setValue(cleaned);
      setInputValue("");
    }
  }

  return (
    <div className="endpointSelect">
      <CreatableSelect<EndpointOption, false>
        classNamePrefix="endpointSelect"
        aria-labelledby={fieldLabel?.labelId}
        aria-describedby={fieldLabel?.hintId}
        aria-label={fieldLabel ? undefined : placeholder}
        value={selectedOption}
        options={options}
        isDisabled={disabled || locked}
        isClearable={!locked}
        inputValue={inputValue}
        placeholder={placeholder}
        noOptionsMessage={() => "没有可选地址，可直接输入"}
        formatCreateLabel={(inputValue) => `使用 "${inputValue}"`}
        onChange={handleChange}
        onCreateOption={handleCreate}
        onInputChange={(newValue, actionMeta) => {
          if (actionMeta.action === "input-change") {
            setInputValue(newValue);
          }
        }}
        onBlur={commitInputValue}
        menuPlacement="auto"
        menuPosition="fixed"
        menuPortalTarget={document.body}
        styles={endpointSelectStyles}
        formatOptionLabel={(option) => (
          <div className="endpointSelectOption">
            <span title={option.value}>{option.value}</span>
            <small>{endpointSourceLabel(option.source)}</small>
          </div>
        )}
      />
      <input
        ref={field}
        type="hidden"
        name={name}
        value={inputValue.trim() || value}
        disabled={disabled}
      />
      {locked && <small>由 udp2raw 接管</small>}
    </div>
  );
}
