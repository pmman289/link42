# 节点插件使用与开发指南

节点插件针对单个节点工作。打开在线节点的工作区，在「节点插件」中选「打开插件」。可以用左右方向键切换标签，用 Home、End 跳到首尾。管理双端 WireGuard 的 udp2raw 和 mimic 请看[连接中间层指南](connection-middleware-plugins.md)。

| 工具 | 需要的能力 | 当前主控要求的 Agent 版本 | 操作范围 |
| --- | --- | --- | --- |
| BIRD 配置 | `node_plugin.bird` | 0.5.9 及以上 | 读取已有配置、校验、保存和重载 |
| 端口台账扫描 | `node_plugin.port_inventory` | 0.5.10 及以上 | 汇总本机 TCP、UDP 监听与 WireGuard 配置 |

插件随主控、前端和 Agent 一起发布。节点上的 BIRD 和监听工具需要单独准备。插件不可用时，先在「节点设置 → Agent 管理」查看版本和上报能力，再检查本机依赖。工具可用仅说明检测通过，具体动作还取决于文件权限、服务状态和最近一次心跳。

## 修改 BIRD 配置

### 先确认校验对象

Agent 优先使用 `/etc/bird/bird.conf`，其次使用 `/etc/bird.conf`。配置树递归列出 `/etc/bird/` 下的 `*.conf` 及兼容的旧主配置，按解析后的路径去重。旧主配置若为符号链接，目标须落在 BIRD 配置目录内。编辑对象必须是已有普通文件，内容使用 UTF-8，单文件上限 512 KiB。插件不提供新建或删除文件的动作。

**校验从主配置出发。** 请先确认运行中的 BIRD 使用相同的主配置，目标文件也被实际包含。树中出现某个文件并不代表 `bird -p` 会读到它。检测到 `bird` 即可上报能力，重载还需要 `birdc` 可以连接守护进程。

### 编辑、校验与保存

1. 在「BIRD 配置文件树」中选中文件。树支持键盘导航，主配置的上级目录默认展开。看到配置树不完整时，先检查读取权限、文件大小和响应限制。
2. 打开已有的引用文件，例如 `/etc/bird/filters.conf`。编辑器默认使用 BIRD 高亮，识别关键字、协议类型、IPv4 和 IPv6 前缀、字符串和注释。可切换纯文本、行号、折行、折叠及补全。语法高亮只辅助阅读。
3. 例如在已被主配置包含的文件末尾添加一行 `# 维护窗口内复核`，点击「校验」。Agent 只把**当前文件**的草稿临时替换到节点上，执行 `bird -p -c <主配置>`，随后尝试恢复原内容和时间戳。其他未保存草稿不会参与这次校验。期间应避免其他进程同时写文件或重载服务。
4. 切换文件时草稿留在当前插件窗口，已修改的文件带星号。点击「保存并刷新」或在编辑区按 Ctrl+S 或 ⌘S，核对变更数量再确认。此操作提交**所有修改过的文件**，整组校验通过后执行一次 `birdc configure`。即使只改了注释，也会触发重载。
5. 等待任务完成，再确认应用结果和运行状态。保存期间继续输入的内容仍是草稿。刷新配置树、切换插件或关闭窗口前留意放弃修改的提示。成功刷新会清空草稿。如果读取失败，或者有未保存修改且节点仅返回部分文件，编辑器会保留原草稿。

### 冲突与恢复

Web 保存时携带每个文件读取时的 `sha256`。Agent 先检查全组的路径、重复项、大小和基线，再将原文件备份到节点。OpenWrt 使用 `/etc/link42/backups/bird/`，其他系统使用 `/var/lib/link42/backups/bird/`。目录权限为 `0700`，备份文件为 `0600`。每个文件在同目录预写，保留属主和权限，替换前再次核对摘要。多个文件依次替换，不能假定整组变更同时可见。

| 现象 | 处理办法 |
| --- | --- |
| 文件已在节点上改变 | 先安全留存未提交的改动，重新读取最新文件并合并，再用新版本保存。不要清空基线强行覆盖。 |
| `valid=false` 或 `applied=false` | 从 `check`、`reload` 的返回码和诊断信息定位错误。若显示 `restored=true`，说明此次写入的文件已恢复。还需核对正在运行的服务。 |
| 写入异常、恢复不完整或节点在操作期间失联 | 暂停再次保存。查任务结果和备份路径，逐个核对当前内容及摘要。保留并发修改，只恢复确认需要恢复的文件，再校验主配置并核对服务状态。 |
| 新版本信息缺失或轮询超时 | 先查原任务和节点内容，避免重复下发。Web 只会更新收到新摘要的草稿基线。 |

应用失败时 Agent 会逆序尝试恢复本次写过的文件，并检查备份和目标摘要。若目标又被别人修改，恢复可能被拒绝。成功响应的 `backup_ref` 是节点本地路径。当前没有独立的在线回滚动作，单独的「校验」也不会创建持久备份。配置、诊断和备份可能包含路由凭据，应按敏感资料保管。

## 登记和核对端口

从「端口台账」开始。主控保存范围和用途，Agent 负责扫描。台账的读写 API 不依赖在线心跳，工作区打开插件及发起扫描需要节点在线。缺少扫描能力时仍可在打开的台账中维护记录。

1. 例如输入起始端口 `51820`、结束端口 `51829`，点「保存范围」。范围包含两端，允许的值是 1 到 65535。保存成功后可立即扫描。单独点击「扫描占用」使用表单当前范围，不会保存该范围。
2. 核对来源后选择「登记」，也可以手动添加。假设 `UDP 51820` 同时来自系统监听和 WireGuard 配置，扫描结果可显示两条，台账只需登记一次。`TCP 51820` 可以单独登记。登记操作不会为服务预留端口或修改防火墙。
3. 点击用途输入框编辑，按 Enter 或移开焦点保存，按 Esc 撤销当前输入。可搜索端口、协议、用途、进程或来源，按页浏览。删除时需确认，只移除台账记录。
4. 缩小已保存的范围会保留历史记录，仍可修改范围外记录的用途。新增条目、修改端口或更换协议时，端口必须落在当前已保存范围内。

### 如何判断结果是否完整

扫描只读本机数据，不向其他主机发包。Agent 优先读取 `ss`，必要时尝试 `netstat`，解析 IPv4、IPv6 和通配监听地址的本地端口。还会合并可用的 `wg` 运行态、受管目录中 wg-quick 文件的 `[Interface]` 监听端口及 OpenWrt UCI 的 WireGuard 接口。按端口、协议和检测来源去重。配置文件中的端口可能尚未启动，进程和 PID 也可能缺失。

| 结果字段 | 含义与下一步 |
| --- | --- |
| `partial=true` | 本地数据源读取不完整，例如监听工具不可用、输出不完整或配置文件无法读取。检查工具、权限和配置格式后重试。 |
| `truncated=true` | 结果在上报时被裁减。单次最多 2,000 条，JSON 结构或字节预算可能更早触发限制。分小段重扫。 |
| `ports=[]` | 本次没有返回记录。结合两个标志和实际服务配置判断，不能据此断定所有端口都空闲。 |

两个标志可以同时出现。Web 也兼容只返回 `truncated` 的旧 Agent。任一标志为真，或过滤掉格式错误、超出本次范围的条目时，页面都会提示「扫描结果不完整」。

## API 与任务契约

以下接口使用主控管理会话。Cookie 会话的写请求须带 `X-Link42-CSRF: 1`，JSON 请求使用 `Content-Type: application/json`。节点身份和第三方 Looking Glass 凭据不能用于这些管理操作。

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/node-plugins` | 内置插件及动作元数据，包括风险和确认提示 |
| GET | `/api/nodes/{node_id}/plugins` | 查看 `node_status`、`available`、`version_supported` 和 `missing_capabilities` |
| POST | `/api/nodes/{node_id}/plugins/{plugin_type}/{action}` | 提交动作，返回 `task_id`、`plugin_type`、`action`、`status` 和 `message` |
| GET | `/api/tasks/{task_id}` | 查看任务状态及 `result` |

插件目录和节点状态返回的 `min_agent_version` 取插件声明及所有动作要求的最高值。BIRD 的写操作要求 0.5.9，因此整组动作都按 0.5.9 判断。客户端应同时检查 `available` 和 `node_status == "online"`。主控还会在入队前复核动作和能力。未知插件或动作返回 404，离线或能力不符返回 409。动作参数错误常见为 400，模型校验失败为 422，请求体或生成的任务超限为 413。

例如向 `POST /api/nodes/{node_id}/plugins/port-inventory/scan` 提交以下请求体。

```json
{
  "payload": {
    "range_start": 51820,
    "range_end": 51829
  }
}
```

读取 `task_id` 后轮询任务。相同节点、任务类型和规范化参数可复用 `pending` 任务。已被领取的 `running` 任务不在此去重范围内。终态包括 `succeeded`、`failed` 和 `cancelled`。关闭插件窗口会停止当前页面的轮询，已受理的任务仍可能执行，可在「任务中心」按节点或任务编号查看进度。

**任务执行成功后还要检查业务结果**，特别是 BIRD 的 `valid`、`applied` 和扫描完整性标志。演练模式下，BIRD 校验和应用会以 `dry_run` 失败上报。

| 插件与动作 | `payload` 的内容 | 主要结果 |
| --- | --- | --- |
| `bird/list` | `{}` | `main_config`、`files`、`partial` |
| `bird/read` | 使用列表返回的 `resource_key` | `content`、`sha256` 及文件元数据 |
| `bird/validate` | `resource_key`、完整 `content` | `valid`、`check` |
| `bird/apply` | `resource_key`、`content`、建议携带 `base_sha256`、可选 `reload` | 单文件扁平结果，含 `applied` |
| `bird/apply_many` | 非空 `files` 数组，每项与单文件相同，`reload` 只在数组外指定一次 | `applied`，成功时 `files` 含新摘要和备份路径 |
| `bird/status` | `{}` | `detect` 和 `birdc show status` 结果，缺少 `birdc` 时 `status` 可为空 |
| `port-inventory/scan` | 整数 `range_start` 和 `range_end` | `ports`、`partial`、`truncated` |

BIRD 的 `reload` 为 JSON 布尔值，默认 `true`。显式设为 `false` 只写入并校验文件。每批最多 256 项，入队前生成的紧凑 UTF-8 任务参数总计不得超过 2 MiB，Agent 整个结果请求上限 1 MiB。拆批前要确保每一批都能独立通过主配置校验。

### 台账数据接口

下表以 `/api/nodes/{node_id}/port-inventory` 为前缀。这组请求直接处理数据库记录，无需轮询。协议统一转为大写，同一节点、协议、端口重复登记返回 409。

| 方法 | 路径后缀 | 参数或用途 |
| --- | --- | --- |
| GET | 无 | 读取范围与记录，可用 `?q=51820` 检索 |
| PUT | `/range` | 直接提交 `{"range_start":51820,"range_end":51829}`，无需 `payload` 包装 |
| POST | `/entries` | 例如 `{"protocol":"UDP","port":51820,"purpose":"WireGuard"}` |
| PATCH | `/entries/{entry_id}` | 只提供要修改的字段，如 `{"purpose":"备用隧道"}` |
| DELETE | `/entries/{entry_id}` | 删除指定台账记录 |

多个窗口操作同一节点时，界面读取台账和新增条目时用 `X-Link42-If-Revision` 传入打开插件时的节点版本。保存范围时传入上一次读取台账或保存范围返回的 `X-Link42-Revision`，编辑或删除单条记录时传入该行的 `revision`。修改用途不会造成范围冲突。若返回 412，界面保留草稿，请先复制需要保留的内容，再重新打开台账核对新值。旧客户端可省略条件头。

## 维护清单

- **主控**　在[插件注册表](../apps/api/link42_api/node_plugins/registry.py)注册 `NodePlugin` 实现，列明动作、风险、能力和版本。按动作显式清洗字段并构造任务。[动作路由](../apps/api/link42_api/routes/plugins.py)统一处理鉴权后的节点检查、去重和任务受理。`requires_confirm` 是界面元数据，服务端仍须独立验证请求。
- **协议**　在[任务要求表](../packages/link42_common/connection_types.py)同步版本与能力。会写入节点的动作，包括临时写入，要进入[演练限制集合](../packages/link42_common/agent_protocol.py)。注意 URL 用 `port-inventory`，任务用 `node_plugin.port_inventory.scan`。
- **Agent**　在[执行注册表](../apps/agent/link42_agent/plugins/registry.py)声明检测和动作白名单。仅接受固定操作，在本机复核路径或参数。读写及回报都要有界，列表遗漏要标明原因。参照 [BIRD](../apps/agent/link42_agent/plugins/bird.py) 和[端口采集](../apps/agent/link42_agent/plugins/port_inventory.py)。
- **前端**　在[插件窗口](../apps/web/src/nodes/PluginsDialog.tsx)按需加载面板，保持标签、文件树、编辑区的可访问名称和键盘操作。切换节点或关闭时忽略过期结果，区分排队、执行、业务失败和不完整数据。
- **回归检查**　覆盖[文件冲突和恢复](../tests/test_bird_changes.py)、[台账范围](../tests/test_port_inventory.py)、[端口采集](../tests/test_node_runtime_ports.py)、[结果上限](../tests/test_agent_reporting.py)及[插件窗口交互](../tests/browser_plugins.py)。联调使用隔离节点、临时配置和测试身份。日志与截图不应包含完整配置或凭据。
