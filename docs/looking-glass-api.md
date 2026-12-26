# Looking Glass API 契约

Link42 为独立 Looking Glass 服务提供只读节点信息和六种异步查询。外部服务只需访问 `/third-party-api/looking-glass/v1`。管理员在面板中维护令牌。有关请求和响应示例，请参阅[调用指南](looking-glass-api-usage.md)。

## 1. 授权边界

第三方服务在每个请求中发送 `Authorization: Bearer <API_TOKEN>`。在服务端保管令牌，避免把它放进网页脚本、URL、日志或共享缓存。管理员登录态和 Agent 身份不能代替第三方令牌。

| 权限 | 可以执行的操作 |
| --- | --- |
| `looking_glass.nodes.read` | 获取节点列表和单个节点详情 |
| `looking_glass.bird.route` | 提交全部六种查询，包括 ping 和 traceroute，并读取同一令牌记录创建的查询 |

这两个权限互相独立。需要展示节点并允许查询的服务应同时申请两项。权限覆盖所有当前节点和后续新增节点。历史列 `allowed_node_ids` 保留在数据库中，当前接口不提供按节点授权。

查询返回的路由信息、管理地址和诊断输出可能包含内部数据。对外展示前应筛选必要字段，将命令输出作为普通文本渲染。令牌只授予可信服务。面向公众的应用还应在入口按用户和来源限流。

## 2. 管理端令牌

管理接口需要管理员会话。使用 Cookie 会话发送写请求时同时提供 `X-Link42-CSRF: 1`。管理端错误沿用 `/api` 的 `detail` 结构。令牌的时间字段是 UTC 日期时间字符串，未带偏移的值按 UTC 读取。第三方接口的时间字段则是 Unix 秒。

| 请求 | 行为 |
| --- | --- |
| `GET /api/integrations/looking-glass/tokens` | 返回 `items`，包含令牌元数据、启用状态、最后使用信息和吊销时间 |
| `POST /api/integrations/looking-glass/tokens` | 创建令牌并返回一次性明文 `token` |
| `PATCH /api/integrations/looking-glass/tokens/{token_id}` | 修改名称、权限、启用状态或期限。省略字段保持原值 |
| `POST /api/integrations/looking-glass/tokens/{token_id}/rotate` | 更换密钥并使旧值立即失效，返回一次性明文。启用新密钥并清除吊销时间，原有到期时间保持不变 |
| `POST /api/integrations/looking-glass/tokens/{token_id}/revoke` | 禁用并记录吊销时间，保留令牌与已有查询记录。再次吊销保留首次时间 |
| `DELETE /api/integrations/looking-glass/tokens/{token_id}` | 删除令牌和关联查询记录，返回 `{"status":"deleted"}` |

创建请求示例

```json
{
  "name": "public-looking-glass",
  "scopes": ["looking_glass.nodes.read", "looking_glass.bird.route"],
  "expires_at": "2027-07-10T00:00:00Z"
}
```

- 名称长度为 1 至 120 个字符，不能仅包含空白或嵌入控制字符。
- 创建时必须提供 `scopes`。更新权限时提交完整列表，至少包含一项受支持的权限。主控去重并排序。
- `expires_at` 可省略。PATCH 显式传 `null` 会清除期限。已经到期的令牌在延长期限前无法使用。
- 吊销后直接 PATCH `enabled=true` 返回 HTTP 409。要恢复访问，应轮换密钥或创建另一条令牌记录。
- 令牌格式为 `l42lg_<public_id>_<secret>`。数据库记录完整令牌的 SHA-256 摘要、公开前缀和末尾 10 个字符。列表、编辑和吊销响应不含明文。

禁用、吊销、删除、轮换、移除查询权限或将期限改到过去，会在同一事务内取消对应的未完成查询。已交给 Agent 的命令可能仍在节点上完成，主控不会用迟到结果重开已取消的查询。轮换保留原令牌记录 ID、新密钥仍可按原权限读取未过期的历史查询。需要完全隔离历史数据时应另建令牌。

## 3. 来源地址与响应头

成功验证凭据时更新 `last_used_at` 和 `last_used_ip`。缺少所需权限的请求也可能已经通过凭据验证。登录限流与令牌审计共用来源判定。

1. 默认记录 TCP 直连来源。仅当直连地址位于 `LINK42_TRUSTED_PROXY_CIDRS` 列出的网段内时解析代理头。配置使用逗号分隔的 IPv4 或 IPv6 网段。
2. 优先读取 `X-Forwarded-For`，缺失时读取标准 `Forwarded` 的 `for` 参数。跨多个同名头保持原始顺序，从最右端逐跳验证。遇到首个不可信地址即停止，忽略其左侧内容。
3. 两种链式头都缺失时，才依次尝试单值 `X-Real-IP` 和 `CF-Connecting-IP`。可信链中存在损坏字段或解析超过 32 跳时回退到直连来源。
4. 代理应清理外部请求携带的转发头，至少确保每一层都追加其真实直连地址。只信任实际的代理地址，避免把整个业务客户端网段列为可信。

例如，直连代理为 `10.1.0.2`，可信网段为 `10.1.0.0/16`，转发链为 `192.0.2.3, 203.0.113.9, 10.1.0.1`。主控记录 `203.0.113.9`，不采用更左侧的值。

管理和第三方 API 响应带有 `Cache-Control: no-store` 和 `X-Request-ID`。报障时可提供请求编号，无需附带令牌或原始输出。

## 4. 第三方端点

下表所有路径均相对于 `/third-party-api/looking-glass/v1`。请求正文使用 JSON，最大 64 KiB。协议只接受规定的参数，不提供任意命令入口。

| 请求 | 参数或请求体 | `operation` |
| --- | --- | --- |
| `GET /nodes` | `region` 精确匹配，`online` 按心跳过滤，`limit` 默认 100、最大 500，`cursor` 使用上页的 `next_cursor` | — |
| `GET /nodes/{node_ref}` | 使用节点列表返回的 `node_ref` | — |
| `POST /nodes/{node_ref}/bird/routes:lookup` | `ip` 为 IPv4 或 IPv6 字面量 | `bird.route_lookup` |
| `POST /nodes/{node_ref}/bird/routes:lookup-origin-as` | `asn` 为 1 至 4294967295 的整数 | `bird.routes_by_origin_as` |
| `POST /nodes/{node_ref}/bird/protocols:lookup` | 无需正文 | `bird.protocols` |
| `POST /nodes/{node_ref}/bird/protocols:lookup-detail` | `protocol_name` 匹配 `[A-Za-z0-9_][A-Za-z0-9_.:-]{0,63}` | `bird.protocol_detail` |
| `POST /nodes/{node_ref}/ping` | `target` 必填，`count` 为 1 至 10，默认 4，`per_probe_timeout_seconds` 为 1 至 10，默认 2 | `ping` |
| `POST /nodes/{node_ref}/traceroute` | `target` 必填，`max_hops` 为 1 至 64，默认 30，`wait_seconds` 为 1 至 10，默认 3，`queries` 为 1 至 5，默认 3 | `traceroute` |
| `GET /queries/{query_id}` | 使用提交响应或 `Location` 提供的查询编号 | 由原查询确定 |

- 节点列表返回 `items` 和 `next_cursor`，末页游标为 `null`。节点引用格式为 `node_<正整数>`。客户端应使用服务端返回值，节点删除后不要继续沿用旧引用。
- 节点对象包含 `name`、`region`、`online`、`last_seen_at`、`ips` 和 `capabilities`。`ips` 包含管理地址、公网地址和入口地址列表。
- `capabilities.bird` 是汇总标记。应分别检查 `bird_route_lookup`、`bird_routes_by_origin_as`、`bird_protocols`、`ping` 和 `traceroute`。两种协议查询共用 `bird_protocols`。
- 诊断目标 `target` 接受 IP 字面量或普通域名。单次探测参数仍受整条命令的时间限制。

## 5. 排队、复用与结果

提交成功返回 HTTP 202、`Location` 和 `Retry-After: 1`。主控按令牌记录、节点、操作和规范化参数识别重复请求。未完成的请求会复用同一查询，成功的请求在其创建后 5 秒内也可复用。因此 202 响应中的 `status` 可能已经是 `succeeded`。

| 约束 | 当前行为 |
| --- | --- |
| 排队容量 | 每个节点最多 20 个未完成的查询。可复用的请求不再占用新名额 |
| 调度 | Agent 单次最多领取 5 项任务。控制任务优先，查询使用 `query` 队列。自升级单独领取，重启确认期间暂停派发 |
| 等待领取 | 创建后 30 秒 |
| 命令时限 | 每项 15 秒 |
| 整体截止 | 创建后 60 秒，由 `deadline_at` 表示 |
| 输出限制 | 下发给 Agent 的 `output_limit_bytes` 为 262144。遇到 `truncated=true` 时输出可能不完整 |
| 可读期限 | 创建后 10 分钟，由 `expires_at` 表示。超过该时间返回 HTTP 410，不能据此认定数据库记录已经物理删除 |

`GET /queries/{query_id}` 正常返回 HTTP 200。根据 `status` 处理 `queued`、`running`、`succeeded`、`failed` 和 `cancelled`。未完成时按响应指示退避轮询。完成时间早于截止的结果在可读期限内仍可获取，迟到的成功报告不能覆盖超时。

查询对象包含 `query_id`、`node_ref`、`operation`、`request`、`status`、五个时间字段、`result` 和 `error`。外部查询编号使用 `lgq_` 前缀，与主控内部 Agent 任务编号分离。失败时应查看 `error.code` 和 `error.message`，并允许 `result` 为 `null`。常见执行错误包括 `query_timeout`、`timeout`、`command_failed` 和 `permission_revoked`。

## 6. HTTP 错误

第三方 API 使用统一的错误对象。例如，节点离线时返回 HTTP 409 和以下正文。

```json
{
  "error": {
    "code": "node_offline",
    "message": "节点当前离线，无法执行查询"
  }
}
```

| HTTP | `error.code` | 含义 |
| --- | --- | --- |
| 400 | `invalid_request` | 参数、请求体或分页游标无效 |
| 401 | `invalid_api_key` | 凭据缺失、无效、被替换、过期、禁用或吊销 |
| 403 | `permission_denied` | 缺少对应权限 |
| 404 | `node_not_found`、`query_not_found`、`not_found` | 节点不存在、查询不存在或不属于该令牌、路径不存在 |
| 405 | `method_not_allowed` | 方法不匹配，检查 `Allow` 响应头 |
| 409 | `node_offline`、`capability_missing`、`conflict` | 节点离线、能力缺失或存储冲突 |
| 410 | `result_expired` | 查询已超过可读期限 |
| 413 | `request_too_large` | 请求体过大 |
| 429 | `query_queue_full` | 节点查询队列已满 |
| 500 | `internal_error` | 主控请求失败 |
| 503 | `unavailable` | 数据库暂不可用。参考 `Retry-After` 并先确认原操作是否已生效 |

## 7. 实现与验证

- [令牌维护](../apps/api/link42_api/routes/integrations.py)和[授权复核](../apps/api/link42_api/looking_glass_permissions.py)处理轮换、吊销和队列取消。
- [第三方路由](../apps/api/link42_api/routes/looking_glass.py)和[请求模型](../apps/api/link42_api/schemas/looking_glass.py)定义公开契约。
- [查询入队](../apps/api/link42_api/looking_glass_requests.py)和[状态聚合](../apps/api/link42_api/looking_glass_queries.py)负责复用、排队和结果投影。
- [授权测试](../tests/test_control_permissions.py)、[代理测试](../tests/test_control_proxy.py)和[任务测试](../tests/test_task_lifecycle.py)覆盖过期、权限变更、来源和迟到结果。
