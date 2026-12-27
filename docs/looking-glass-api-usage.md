# Looking Glass API 调用文档

本文面向独立 Looking Glass 服务开发者，说明如何调用 Link42 暴露的第三方 API。

所有示例使用保留域名、文档地址和占位令牌。实际请求从 Looking Glass 服务端发出，使用 HTTPS 访问主控的 `/third-party-api/looking-glass/v1` 路径。请勿把密钥发送到浏览器或记录在 URL 中。

管理员可在系统设置中创建令牌，具体权限、来源地址和轮换策略见[接口契约](looking-glass-api.md)。需要展示节点并允许提交查询的服务同时勾选两项权限。

| 权限 | 访问范围 |
| --- | --- |
| `looking_glass.nodes.read` | 读取当前节点和后续新增节点的列表和详情 |
| `looking_glass.bird.route` | 提交 BIRD、ping、traceroute 查询并读取本令牌记录创建的结果 |

第三方 API 时间使用 Unix 秒。响应中的 `X-Request-ID` 可用于排查失败请求。主控返回 `Cache-Control: no-store`。经过反向代理时，管理员必须显式配置可信网段，主控才按从右到左的顺序解析转发链。

## 1. 鉴权

每次调用均应携带同一服务的专用令牌。

```http
Authorization: Bearer <API_TOKEN>
```

示例

```bash
curl -H "Authorization: Bearer <API_TOKEN>" \
  https://link42.example.com/third-party-api/looking-glass/v1/nodes
```

令牌缺失、无效、被替换、到期、停用或吊销时返回 HTTP 401。

```json
{
  "error": {
    "code": "invalid_api_key",
    "message": "API Token 无效或已过期"
  }
}
```

## 2. 获取节点列表

```http
GET /third-party-api/looking-glass/v1/nodes
```

权限要求

```text
looking_glass.nodes.read
```

查询参数

```text
region    可选，按节点地域精确过滤
online    可选，true 或 false
limit     可选，默认 100，最大 500
cursor    可选，原样传回上一页的 next_cursor。值为 null 时结束分页
```

请求示例

```bash
curl -H "Authorization: Bearer <API_TOKEN>" \
  "https://link42.example.com/third-party-api/looking-glass/v1/nodes?online=true&limit=100"
```

响应示例

```json
{
  "items": [
    {
      "node_ref": "node_8",
      "name": "sample-node",
      "region": "华南",
      "online": true,
      "last_seen_at": 1783675800,
      "ips": {
        "management_ip": "198.51.100.8",
        "public_ip": "192.0.2.8",
        "endpoint_ips": ["192.0.2.8", "198.51.100.8"]
      },
      "capabilities": {
        "bird": true,
        "bird_route_lookup": true,
        "bird_routes_by_origin_as": true,
        "bird_protocols": true,
        "ping": true,
        "traceroute": true
      }
    }
  ],
  "next_cursor": null
}
```

字段说明

- `node_ref`  Looking Glass 后续调用使用的节点引用。
- `name`  节点名称。
- `region`  节点保存的原始地域。控制台中的自动分组不改变精确过滤条件。例如「广州」在拓扑中归入「内地」，查询该节点时仍使用 `region=广州`。
- `online`  节点 Agent 是否在线。
- `last_seen_at`  节点最后心跳时间，Unix 秒级时间戳。
- `ips.management_ip`  管理地址。
- `ips.public_ip`  公网地址。
- `ips.endpoint_ips`  节点入口地址列表。
- `capabilities.bird_route_lookup`  该节点是否支持 BIRD 路由查询。
- `capabilities.bird_routes_by_origin_as`  该节点是否支持按来源 ASN 查询 BIRD 路由。
- `capabilities.bird_protocols`  该节点是否支持 BIRD 协议状态和协议详情查询。
- `capabilities.ping`  该节点是否支持 ping 查询。
- `capabilities.traceroute`  该节点是否支持 traceroute 查询。

## 3. 获取节点详情

```http
GET /third-party-api/looking-glass/v1/nodes/{node_ref}
```

权限要求

```text
looking_glass.nodes.read
```

请求示例

```bash
curl -H "Authorization: Bearer <API_TOKEN>" \
  https://link42.example.com/third-party-api/looking-glass/v1/nodes/node_8
```

响应结构与节点列表中的单个对象相同。使用接口返回的 `node_ref`，并检查 `online` 和所需操作的具体能力。

## 4. 提交 BIRD 路由查询

```http
POST /third-party-api/looking-glass/v1/nodes/{node_ref}/bird/routes:lookup
```

权限要求

```text
looking_glass.bird.route
```

请求体

```json
{
  "ip": "192.0.2.42"
}
```

`ip` 必须是合法 IPv4 或 IPv6 字面量。BIRD 只查询地址，不接受 `%eth0` 这类作用域后缀。

请求示例

```bash
curl -i \
  -H "Authorization: Bearer <API_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{"ip":"192.0.2.42"}' \
  https://link42.example.com/third-party-api/looking-glass/v1/nodes/node_8/bird/routes:lookup
```

成功时返回 `202 Accepted`，响应头包含轮询地址和等待秒数。

```http
HTTP/1.1 202 Accepted
Location: /third-party-api/looking-glass/v1/queries/lgq_xxx
Retry-After: 1
```

```json
{
  "query_id": "lgq_xxx",
  "status": "queued",
  "node_ref": "node_8",
  "operation": "bird.route_lookup",
  "request": {
    "ip": "192.0.2.42",
    "normalized_ip": "192.0.2.42"
  },
  "created_at": 1783675800,
  "started_at": null,
  "finished_at": null,
  "deadline_at": 1783675860,
  "expires_at": 1783676400,
  "result": null,
  "error": null
}
```

保存 `query_id` 和 `Location`。相同令牌、节点、操作和规范化参数会复用进行中的查询，创建后 5 秒内的成功结果也可复用。检查响应中的 `status`，只在 `queued` 或 `running` 时继续轮询。

## 5. 提交 BIRD ASN 路由查询

```http
POST /third-party-api/looking-glass/v1/nodes/{node_ref}/bird/routes:lookup-origin-as
```

权限要求

```text
looking_glass.bird.route
```

请求体

```json
{
  "asn": 64512
}
```

`asn` 必须是 1 到 4294967295 的整数。Agent 使用下列固定格式。

```text
birdc show route where bgp_path.last = 64512 all primary
```

成功时返回 `202 Accepted` 和 `query_id`，`operation` 为 `bird.routes_by_origin_as`。

## 6. 提交 ping 查询

```http
POST /third-party-api/looking-glass/v1/nodes/{node_ref}/ping
```

权限要求

```text
looking_glass.bird.route
```

请求体

```json
{
  "target": "192.0.2.42",
  "count": 4,
  "per_probe_timeout_seconds": 2
}
```

- `target` 必填，可以是 IP 或普通域名。IPv6 链路本地地址可带节点的接口名，例如 `fe80::1%br-lan`。
- `count`  可选，1 到 10，默认 4。
- `per_probe_timeout_seconds`  可选，1 到 10，默认 2。

成功时返回 `202 Accepted` 和 `query_id`，`operation` 为 `ping`。

## 7. 提交 BIRD 协议状态查询

```http
POST /third-party-api/looking-glass/v1/nodes/{node_ref}/bird/protocols:lookup
```

权限要求

```text
looking_glass.bird.route
```

该接口不需要请求体。Agent 使用下列固定格式。

```text
birdc show protocols
```

成功时返回 `202 Accepted` 和 `query_id`，`operation` 为 `bird.protocols`。

## 8. 提交 BIRD 协议详情查询

```http
POST /third-party-api/looking-glass/v1/nodes/{node_ref}/bird/protocols:lookup-detail
```

权限要求

```text
looking_glass.bird.route
```

请求体

```json
{
  "protocol_name": "bgp_peer1"
}
```

`protocol_name` 只允许 1 到 64 个字符，可使用字母、数字、`_`、`.`、`:`、`-`，且首字符必须是字母、数字或 `_`。Agent 使用下列固定格式。

```text
birdc show protocols all bgp_peer1
```

成功时返回 `202 Accepted` 和 `query_id`，`operation` 为 `bird.protocol_detail`。

## 9. 提交 traceroute 查询

```http
POST /third-party-api/looking-glass/v1/nodes/{node_ref}/traceroute
```

权限要求

```text
looking_glass.bird.route
```

请求体

```json
{
  "target": "example.com",
  "max_hops": 30,
  "wait_seconds": 3,
  "queries": 3
}
```

- `target` 必填，可以是 IP 或普通域名。IPv6 链路本地地址可带节点的接口名，例如 `fe80::1%br-lan`。
- `max_hops`  可选，1 到 64，默认 30。
- `wait_seconds`  可选，1 到 10，默认 3。
- `queries`  可选，1 到 5，默认 3。

成功时返回 `202 Accepted` 和 `query_id`，`operation` 为 `traceroute`。

## 10. 读取查询状态和结果

```http
GET /third-party-api/looking-glass/v1/queries/{query_id}
```

权限要求

```text
looking_glass.bird.route
```

请求示例

```bash
curl -H "Authorization: Bearer <API_TOKEN>" \
  https://link42.example.com/third-party-api/looking-glass/v1/queries/lgq_xxx
```

处理中响应

```json
{
  "query_id": "lgq_xxx",
  "status": "running",
  "node_ref": "node_8",
  "operation": "bird.route_lookup",
  "request": {
    "ip": "192.0.2.42",
    "normalized_ip": "192.0.2.42"
  },
  "created_at": 1783675800,
  "started_at": 1783675801,
  "finished_at": null,
  "deadline_at": 1783675860,
  "expires_at": 1783676400,
  "result": null,
  "error": null
}
```

成功响应

```json
{
  "query_id": "lgq_xxx",
  "status": "succeeded",
  "node_ref": "node_8",
  "operation": "bird.route_lookup",
  "request": {
    "ip": "192.0.2.42",
    "normalized_ip": "192.0.2.42"
  },
  "created_at": 1783675800,
  "started_at": 1783675801,
  "finished_at": 1783675802,
  "deadline_at": 1783675860,
  "expires_at": 1783676400,
  "result": {
    "command": "birdc show route for 192.0.2.42 all",
    "exit_code": 0,
    "stdout": "BIRD 2.0.12 ready.\nTable master4:\n...",
    "stderr": "",
    "truncated": false,
    "duration_ms": 83
  },
  "error": null
}
```

失败响应示例

```json
{
  "query_id": "lgq_xxx",
  "status": "failed",
  "node_ref": "node_8",
  "operation": "bird.route_lookup",
  "request": {
    "ip": "192.0.2.42",
    "normalized_ip": "192.0.2.42"
  },
  "created_at": 1783675800,
  "started_at": 1783675801,
  "finished_at": 1783675802,
  "deadline_at": 1783675860,
  "expires_at": 1783676400,
  "result": {
    "command": "birdc show route for 192.0.2.42 all",
    "exit_code": 1,
    "stdout": "",
    "stderr": "bird: No such table",
    "truncated": false,
    "duration_ms": 40,
    "error_code": "command_failed",
    "error": "BIRD 查询执行失败"
  },
  "error": {
    "code": "command_failed",
    "message": "BIRD 查询执行失败"
  }
}
```

旧记录关联的任务与查询节点、队列或操作不符时，结果标记为 `failed`，返回 `query_task_mismatch`，不会展示其他任务的内容。请重新提交查询。

HTTP 200 表示读取成功。应根据正文中的 `status` 判断查询是否成功。失败时先处理 `error.code` 和 `error.message`。`result` 可能为空，也可能保留裁剪后的原始输出。展示时作为纯文本处理，并提示用户 `truncated=true` 代表输出不完整。

ping 成功时，`result.command` 示例如下。

```text
ping -c 4 -W 2 192.0.2.42
```

traceroute 成功时，`result.command` 示例如下。

```text
traceroute -n -m 30 -w 3 -q 3 example.com
```

BIRD ASN 路由查询成功时，`result.command` 示例如下。

```text
birdc show route where bgp_path.last = 64512 all primary
```

BIRD 协议状态查询成功时，`result.command` 采用下列格式。

```text
birdc show protocols
```

BIRD 协议详情查询成功时，`result.command` 示例如下。

```text
birdc show protocols all bgp_peer1
```

## 11. 查询状态

```text
queued       已入队，等待节点 Agent 拉取
running      节点 Agent 正在执行
succeeded    执行完成
failed       执行失败
cancelled    查询被取消
```

建议轮询策略

```text
首次按 Retry-After 指定的秒数等待，当前为 1 秒
后续在 queued 或 running 状态下按 1 秒、2 秒退避
达到 deadline_at 后读取一次最终状态并停止轮询
```

排队等待领取最多 30 秒，单条命令时限为 15 秒，整体截止时间为创建后 60 秒。已按时完成的结果在截止后仍可读取。自创建起满 10 分钟，读取会返回 `410 result_expired`。

轮换、吊销、停用、删除或移除查询权限会取消该令牌的未完成查询。轮换会更换密钥，保留令牌记录和可读期限内的历史结果。若需平滑切换，先创建另一条新令牌，再等待旧令牌的查询完成后吊销它。新建的令牌不能读取原令牌的查询。

## 12. 常见错误

```text
400 invalid_request          请求格式错误、IP 非法或目标地址非法
401 invalid_api_key          API Token 不存在、禁用、吊销或过期
403 permission_denied        Token 缺少所需权限
404 node_not_found           节点不存在
404 query_not_found          查询不存在或不属于当前令牌
404 not_found                路径不存在
405 method_not_allowed       HTTP 方法不匹配
409 node_offline             节点离线
409 capability_missing       节点不支持对应查询能力
409 conflict                 更新冲突
410 result_expired           查询结果已过期
413 request_too_large        请求体大于 64 KiB
429 query_queue_full         节点已有 20 个未完成查询
500 internal_error           主控请求失败
503 unavailable              数据库暂不可用，遵守 Retry-After
```

下例为 HTTP 409 的错误正文。遇到连接中断或 5xx 时，先核对已有查询状态，避免重复提交。

```json
{
  "error": {
    "code": "node_offline",
    "message": "节点当前离线，无法执行查询"
  }
}
```

## 13. 完整调用流程

```bash
# 1. 读取节点
curl -H "Authorization: Bearer <API_TOKEN>" \
  https://link42.example.com/third-party-api/looking-glass/v1/nodes

# 2. 对指定节点提交 BIRD 查询
curl -i \
  -H "Authorization: Bearer <API_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{"ip":"192.0.2.42"}' \
  https://link42.example.com/third-party-api/looking-glass/v1/nodes/node_8/bird/routes:lookup

# 3. 使用返回的 query_id 轮询结果
curl -H "Authorization: Bearer <API_TOKEN>" \
  https://link42.example.com/third-party-api/looking-glass/v1/queries/lgq_xxx
```
