# 表单校验开发规范

表单执行器位于 [formValidation.ts](../apps/web/src/formValidation.ts)，字段规则位于 [formRules.ts](../apps/web/src/formRules.ts)。后端请求模型按业务拆分到 [schemas](../apps/api/link42_api/schemas/)。表单负责及时提示和聚焦，主控在写入前还要核对权限、资源归属、当前状态和并发冲突。

## 表单接入

1. 为有用户输入的提交表单声明 `FormRule`。字段名与控件的 `name` 一致，动态必填条件同时用于规则和页面的必填标记。
2. 在 `fields` 定义必填项和单字段格式。可选空值会跳过字段级校验。跨字段关系与上下文约束写在规则的 `validate` 中。
3. 提交前调用 `validateForm`。成功时使用返回的 `FormData` 组装请求，复选框组通过 `getAll` 读取。编辑表单区分省略字段、显式清空和填写新值。
4. 校验失败会抛出 `FormValidationError`，其中 `issues` 保存所有问题。执行器设置控件的 `aria-invalid` 与自定义错误，聚焦首个可定位的错误字段，并在输入变化时清理旧提示。对于没有对应控件的问题，提交入口应展示可操作的错误说明。
5. 服务端返回失败时保留当前输入，不把密码、令牌、原始请求、异常堆栈或内部对象写入页面错误提示。

下面的例子使用已有的字段读取函数，演示独立校验规则与提交入口。

```ts
import { fieldString } from "./formRules";
import { validateForm, type FormRule } from "./formValidation";

export const exampleFormRule: FormRule = {
  fields: [{ name: "name", label: "名称", required: true }],
  validate: (values) =>
    fieldString(values, "name") === "reserved"
      ? [{ field: "name", message: "该名称已被保留，请更换" }]
      : [],
};

export function readExample(form: HTMLFormElement) {
  const values = validateForm(form, exampleFormRule);
  return { name: String(values.get("name")).trim() };
}
```

## 请求边界

| 场景 | 校验重点 |
| --- | --- |
| 节点与连接 | 数据库编号须为正整数且不超过 9223372036854775807。路径使用十进制数字。接口名最长 15 字符，拒绝以连字符开头以及 `.`、`..` |
| GRE | 接口名仅允许 ASCII 字母、数字、下划线和连字符。外层地址必须同族，IPv6 zone 须为合法接口名。可选 GRE Key 是 0 至 4294967295 的十进制字符串 |
| WireGuard | 单值字段拒绝换行。IPv6 隧道显式指定 MTU 时不能低于 1280。部署时重新校验接口实例、预览快照和当前任务 |
| 链路监测 | 地址必须为 IPv4 或 IPv6 字面量。间隔为 1 至 300 秒，保留期为 1 至 90 天。PATCH 只提交要修改的字段。切换目标后历史样本不会进入新目标的图表或摘要 |
| Looking Glass 令牌 | 名称为 1 至 120 字符，至少选择一个有效权限。管理端创建和修改请求与第三方查询的错误结构不同 |

## Looking Glass 令牌表单

`lookingGlassTokenFormRule` 校验 `lg_name` 和 `lg_scopes`，[tokenSettings.ts](../apps/web/src/tokenSettings.ts) 负责转换为管理端请求。令牌权限覆盖当前和后续新增节点。

- `looking_glass.nodes.read` 允许读取节点列表与详情。
- `looking_glass.bird.route` 允许发起全部 BIRD、ping、traceroute 查询，并读取本令牌记录创建的查询。
- `lg_expires_at` 使用浏览器本地时间。修改期限时必须选用有效的未来时间，提交前转换为 UTC。没有修改时省略 `expires_at`，避免丢失原来的秒和微秒。清空期限发送 `null`。
- `lg_enabled` 只有在编辑未吊销的令牌且状态发生变化时才提交。吊销后不能通过普通编辑重新启用旧密钥。移除查询权限或停用令牌会取消未完成的查询。

管理端 `/api/integrations/looking-glass/tokens` 路径使用管理员会话。Cookie 写入请求携带 `X-Link42-CSRF: 1`。模型校验失败返回 HTTP 422 和 `detail` 列表，字段包括 `loc`、`msg` 和 `type`。业务错误的 `detail` 也可能为字符串。

第三方 `/third-party-api/looking-glass/v1` 路径使用独立的 Bearer 令牌。请求参数错误返回 HTTP 400 和 `error.code=invalid_request`。完整状态、错误码和轮换行为见 [Looking Glass API 契约](looking-glass-api.md)。

## 测试

- [表单规则测试](../apps/web/src/formRules.test.ts)覆盖必填、可选、范围、格式、动态条件和跨字段冲突。
- [令牌设置测试](../apps/web/src/tokenSettings.test.ts)覆盖权限集合、时区转换、时间精度、禁用和吊销。
- [控制面授权测试](../tests/test_control_permissions.py)、[连接测试](../tests/test_control_connections.py)和[监测测试](../tests/test_control_monitoring.py)覆盖直接 API 请求、并发状态变化和无效输入。
- 新表单还应通过真实浏览器检查错误聚焦、修改后恢复、错误提交时的输入保留及键盘操作。

```bash
npm test --prefix apps/web
npm run build --prefix apps/web
.venv/bin/python -m pytest -q -m 'not runs_artifact' tests/test_control_*.py
```
