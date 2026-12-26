# 对外契约和边界

- 以 [0.6.34 操作清单](../tests/contracts/v0_6_34.routes) 固定原 112 个 HTTP 操作。含 107 个 OpenAPI 操作、站点 Logo 和 4 个安装资源接口。静态入口、默认图标和 SPA 回退额外按配置挂载，不能截获后端路径。
- 保留 link42_api.main:app，/api 下管理员接口默认要求会话，Cookie 写入需要 X-Link42-CSRF。登录、品牌、探针与约定的 Agent 路径独立验证。第三方 /third-party-api/looking-glass/v1 继续使用受限令牌和 error.code、error.message 结构。
- Web 通过同源 HTTPS 使用 JSON，客户端将旧版无偏移时间按 UTC 解读。保留 configs 和 interfaces 别名，手动部署和接管要求变更计划，双端受管连接在明确提交后入队。
- 节点协议 1 保留注册、心跳、轮询、回报、监测及原有动作名。可选字段须兼容旧节点。敏感输入不回显到日志、任务列表、校验异常和监控。
- 新增 GET /api/ready 检查数据库，GET /api/metrics 提供当前进程统计，GET /api/tasks 只读查询任务摘要。后两者只允许主控管理员。
