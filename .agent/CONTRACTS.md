# 对外契约和边界

- 以 [0.6.34 操作清单](../tests/contracts/v0_6_34.routes) 固定原 112 个 HTTP 操作。含 107 个 OpenAPI 操作、站点 Logo 和 4 个安装资源接口。静态入口、默认图标和 SPA 回退额外按配置挂载，不能截获后端路径。
- 保留 link42_api.main:app，/api 下管理员接口默认要求会话，Cookie 写入需要 X-Link42-CSRF。登录、品牌、探针与约定的 Agent 路径独立验证。第三方 /third-party-api/looking-glass/v1 继续使用受限令牌和 error.code、error.message 结构。
- Web 通过同源 HTTPS 使用 JSON，客户端将旧版无偏移时间按 UTC 解读。保留 configs 和 interfaces 别名，手动部署和接管要求变更计划，双端受管连接在明确提交后入队。
- 节点协议 1 保留注册、心跳、轮询、回报、监测及原有动作名。可选字段须兼容旧节点。敏感输入不回显到日志、任务列表、校验异常和监控。
- 新增 GET /api/ready 检查数据库，GET /api/metrics 提供当前进程统计，GET /api/tasks 只读查询任务摘要。后两者只允许主控管理员。
- [0.6.34 OpenAPI 结构](../tests/contracts/v0_6_34.openapi)由旧版实际应用导出。每行是 HTTP 操作或模型，按制表符列出方法标识、参数、媒体类型、状态或字段，! 必传，? 可省略。test_openapi_compatibility.py 对比 107 个接口与 89 个模型，另保留五个隐藏下载/品牌路由测试。新增模型为 HttpMetrics、TaskActivity 和 TaskPage。
- 变更清单包括四个输入模型。创建 Looking Glass 令牌必须提供非空 scopes，避免旧默认值绕过验证。监测 PATCH 允许省略目标地址。更新节点名称、入口列表与端口台账的协议、端口、用途、来源可省略但拒绝 null。监测上报新增可选 target_host 以排除目标切换前的旧结果。保留既有允许清空的字段，例如令牌 expires_at。路径编号须为范围内的十进制正整数，GRE 数值范围和错误响应见接口校验及测试。
- 安装脚本与 UDP2RAW 白名单文件从 LINK42_INSTALL_ASSET_DIR 加载，设置后缺文件不回退至其他版本。未指定时支持镜像与源码检出。版本化 Agent 资产仍由 LINK42_AGENT_RELEASE_DIR 的清单控制。
- 插件目录与节点状态用全部动作的最高版本门槛，BIRD 0.5.9、端口台账 0.5.10。扫描响应的 partial 指数据来源未完整读取，truncated 指记录或字节预算不足。缺字段按旧版本处理。
- WireGuard 主机与端口分栏，IPv6 可带方括号和有效的本地接口作用域。mimic 绑定网卡须非空，link_type 仅接受 eth、none。新设 udp2raw 共享密码单行，最多 999 个 UTF-8 字节，留空继续使用旧值或自动生成。
- Agent 可宣告 gre.start_with_config。主控为该节点只派发带完整快照的 gre.start_interface。成功回报 config_applied 后更新基线，失败保留上次成功值。未宣告能力的 0.6 节点继续按 apply、start 两步执行，旧版本的两步操作无法提供相同的回退保证。OpenWrt 大批 UCI 任务新增 command_count 和 commands_truncated，仅影响成功命令明细。
- 节点可宣告 wireguard.rename_with_rollback。主控确认该能力后，手动计划和双端连接的改名在一个 apply_config 内执行，携带 rename_with_rollback。仅在收到匹配旧名的 rename_cleanup.confirmed 后才解除预留。旧节点保留既有三步操作，先停止、再删除、最后部署。升级前请保存原配置。
