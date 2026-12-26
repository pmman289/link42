# 项目目录与维护入口

初次安装从 [README](../README.md) 开始。需要追踪一次变更从提交到节点回报的完整路径时，先读[架构与数据流](architecture.md)。下表按维护目标列出相关代码，测试的运行环境和命令见[测试指南](testing-guide.md)。

## 应用与共享代码

| 目录 | 职责与入口 |
| --- | --- |
| [apps/api/link42_api](../apps/api/link42_api/) | FastAPI 主控。[main.py](../apps/api/link42_api/main.py) 组装生命周期、中间件、路由和可选静态面板。[routes](../apps/api/link42_api/routes/) 处理 HTTP，[schemas](../apps/api/link42_api/schemas/) 定义输入输出，[models.py](../apps/api/link42_api/models.py) 定义持久化模型。 |
| [apps/web/src](../apps/web/src/) | React 控制台。[console](../apps/web/src/console/) 管理会话、导航、刷新与对话框，[api.ts](../apps/web/src/api.ts) 统一请求，[nodes](../apps/web/src/nodes/) 和 [connections](../apps/web/src/connections/) 组织业务界面，[styles](../apps/web/src/styles/) 保存主题与区域样式。 |
| [apps/agent/link42_agent](../apps/agent/link42_agent/) | 节点进程。[main.py](../apps/agent/link42_agent/main.py) 调度心跳、领取、执行与回报，[client.py](../apps/agent/link42_agent/client.py) 管理通信和重传，[task_handlers.py](../apps/agent/link42_agent/task_handlers.py) 分发允许的动作。 |
| [packages/link42_common](../packages/link42_common/) | [版本](../packages/link42_common/version.py)、[动作与能力要求](../packages/link42_common/connection_types.py)、[协议限额与演练范围](../packages/link42_common/agent_protocol.py)，以及时间、诊断参数和日志脱敏工具。 |
| [packages/link42_wireguard](../packages/link42_wireguard/) | 共用的 `wg-quick` 解析和渲染逻辑。修改字段时同时检查导入、差异、下发和节点读取。 |

## 沿业务路径定位代码

| 要排查的行为 | 从这些位置开始 |
| --- | --- |
| 登录、会话、代理与错误 | [Web 鉴权](../apps/api/link42_api/web_access.py) → [会话](../apps/api/link42_api/web_sessions.py) → [账号路由](../apps/api/link42_api/routes/account.py)。表单约束见[校验指南](form-validation.md)。 |
| 节点上线、轮换与退役 | [节点路由](../apps/api/link42_api/routes/nodes.py)、[心跳与能力](../apps/api/link42_api/node_runtime.py)、[退役影响](../apps/api/link42_api/node_retirement.py)。节点侧见[运行说明](agent-runtime.md)。 |
| 导入、接管与单端部署 | [导入与接管](../apps/api/link42_api/routes/imports.py) → [部署计划](../apps/api/link42_api/routes/plans.py) → [接口任务](../apps/api/link42_api/wireguard_tasks.py) → [节点文件操作](../apps/agent/link42_agent/system.py)。 |
| 双端 WireGuard | [受管连接路由](../apps/api/link42_api/routes/managed_links.py)、[入口和端口分配](../apps/api/link42_api/managed_deployment.py)、[中间层编排](../apps/api/link42_api/middleware_deployment.py)。角色与恢复见[中间层指南](connection-middleware-plugins.md)。 |
| GRE 与系统网络 | [连接路由](../apps/api/link42_api/routes/connections.py) → [GRE 参数与任务](../apps/api/link42_api/gre_service.py) → [节点 GRE](../apps/agent/link42_agent/gre.py)。两种协议共用 [OpenWrt 网络恢复](../apps/agent/link42_agent/openwrt_network.py)。 |
| 任务延迟、重复或失败 | [领取与回报路由](../apps/api/link42_api/routes/agent.py)、[队列](../apps/api/link42_api/task_queue.py)、[依赖和超时](../apps/api/link42_api/task_lifecycle.py)、[连接状态回写](../apps/api/link42_api/connection_state.py)。[任务中心](../apps/web/src/TaskCenter.tsx) 展示历史和[未完成清理](../apps/api/link42_api/connection_cleanup.py)。 |
| 拓扑与监测 | [节点探测](../apps/agent/link42_agent/link_monitor.py) → [调度与汇总](../apps/api/link42_api/monitoring.py) → [拓扑数据](../apps/api/link42_api/topology.py) → [画布](../apps/web/src/TopologyCanvas.tsx)与[监测窗口](../apps/web/src/MonitorDialog.tsx)。 |
| BIRD、端口台账与外部查询 | [主控插件](../apps/api/link42_api/node_plugins/)与[节点插件](../apps/agent/link42_agent/plugins/)配套注册。[节点插件指南](node-plugin-architecture.md)解释配置与扫描。[Looking Glass 接口](looking-glass-api.md)和[调用指南](looking-glass-api-usage.md)面向外部查询。 |
| 主控迁移与节点升级 | [启动预检](../apps/api/link42_api/startup.py)、[结构修订](../apps/api/link42_api/migrations/)、[敏感字段迁移](../apps/api/link42_api/storage_migration.py)。节点升级依次查看[资产选择](../apps/api/link42_api/agent_releases.py)、[节点替换](../apps/agent/link42_agent/upgrade.py)与[回执核对](../apps/api/link42_api/upgrade_progress.py)。 |

## 构建、部署与验证

- [pyproject.toml](../pyproject.toml) 管理 Python 包、测试和静态检查。[主控依赖锁](../deploy/controller.lock) 与 [Web 依赖锁](../apps/web/package-lock.json) 用于可复现安装。Web 构建入口见 [package.json](../apps/web/package.json)。
- [Dockerfile.controller](../Dockerfile.controller) 组装主控镜像。[Compose](../deploy/docker-compose.yml)、[环境模板](../deploy/controller.env.example)与 [systemd 单元](../deploy/systemd/) 对应[运维手册](operations-notes.md)中的部署方式。
- [节点安装器](../deploy/sh/link42-agent.sh) 和 [udp2raw 资源](../udp2raw_sh/) 由主控托管。参阅[节点接入](agent-public-deployment.md)、[Agent 构建](agent-binary-build.md)、[版本与升级](agent-versioning-and-upgrade.md)和[安装器审查](installer-audit.md)。
- [脚本索引](../scripts/README.md)区分检查、实验、构建与推送。[发布说明](release-build-and-push.md)列出镜像验收和离线导出步骤。构建生成的 `apps/web/dist/`、`build/`、`dist/` 与仓库源码分开。
- [tests](../tests/) 包含 Python 单元与集成用例、[旧版接口基线](../tests/contracts/)、浏览器工作流和专项基准。Web 单元测试与对应模块同目录。执行被测脚本、二进制和实机实验前阅读[隔离要求](testing-guide.md#按执行环境选择用例)。
- [持续集成](../.github/workflows/security.yml)定义自动检查。专项验证见[数据库兼容性](database-compatibility.md)、[性能对比](performance.md)和[稳定性](stability.md)。设计变更见[项目决策](project-decisions.md)。[历史记录](history/)中的命令和结论仅适用于各自的旧提交。

## 运行数据

Compose 使用挂载在 `/link42` 的 `link42-runtime` 命名卷。主控 systemd 模板默认使用 `/var/lib/link42-controller`。两种布局都要保留 `data/link42.db`、`config/` 和实际生效的主密钥，外置密钥需另存。升级前先核对[原部署的路径和备份](operations-notes.md#停写与备份)。

节点的 Agent 凭据、WireGuard 文件、GRE 配置、中间层实例与本机备份保存在对应节点。主控备份无法还原这些本地文件。具体位置按[节点服务后端](agent-runtime.md#配置文件与服务)和安装方式核对。
