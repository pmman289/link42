# 需求追踪矩阵

原有行为按基线、路由清单和有效断言保存。每一行的证据文件均位于 tests 或 apps/web/src，运行结果以 TEST_REPORT 为准。

| 编号 | 使用场景与验收边界 | 证据 |
|---|---|---|
| R01 | 首次引导、修改账号与密码、退出、过期、CSRF、代理、跨域、请求体与日志脱敏 | test_web_sessions、test_security、test_api_workflows |
| R02 | 站点名、Logo、主控 URL、同源安装资源、明暗主题和失效重试 | test_controller_downloads、browser_workflows、agentInstall.test |
| R03 | 节点分组、搜索、在线窗口、系统与能力、IPv4/IPv6 入口、手填地址、一次性凭据及轮换 | test_node_addresses、test_point_to_point_rules、nodeForms.test |
| R04 | 普通删除和离线退役分离，影响快照复核，保留对端及机器文件 | test_node_retirement、browser_workflows |
| R05 | 手动 WG 单 Peer、可选端口、保活 0、扩展项、部署预览、差异脱敏、确认、启停和清理 | test_wireguard_lifecycle、test_wireguard_parser、wireguardForms.test |
| R06 | 受管 WG 两端生成、改名、路由、端点、密钥、幂等、失败与中间层配置 | test_managed_link_lifecycle、test_middleware_instances、test_point_to_point_rules |
| R07 | 手动/双端 GRE、IPv4/v6 外层、NAT 映射、MTU、风险确认、生命周期 | greForms.test、test_agent_system、test_api_workflows |
| R08 | 现有 wg-quick 去重扫描、只读导入、多 Peer 限制、接管与双端替换确认 | test_import_scans、test_wireguard_lifecycle |
| R09 | 拓扑保存与恢复、并行链路、全屏、键盘、故障优先、按状态和协议过滤 | topology*.test、networkOverview.test、browser_workflows |
| R10 | 双向监测与单端监测、目标、采样、延迟/丢包/抖动、保留时长、历史窗口 | test_monitoring、monitorSeries.test、browser_workflows |
| R11 | 插件发现、BIRD 文件草稿/校验/应用/状态、端口用途和范围管理 | test_bird_changes、test_port_inventory、birdDrafts.test、portInventoryState.test |
| R12 | Looking Glass 独立授权、有效期、节点读取和网络查询权限均覆盖所有现有及新增节点、查询幂等、限流、异步结果、撤销 | test_point_to_point_rules、test_audit_regressions |
| R13 | Agent 注册心跳、分批领取、回报、能力安全边界、超时、重试、离线重连与升级 | test_agent_transport、test_agent_reporting、test_task_lifecycle、test_upgrade_rollback |
| R14 | Linux 与 OpenWrt 配置、服务、备份与回滚，保留既有部署入口 | test_agent_system、test_openwrt_network、test_agent_file_safety、隔离用例 |
| R15 | 旧库备份、主密钥校验、增量迁移、约束与回滚说明 | test_storage_migration、test_audit_regressions、test_schema_revisions |
| R16 | 新增任务历史、受限的运行指标、请求编号和数据库就绪检查 | test_operations、browser_workflows |
| R17 | 干净安装、静态检查、打包、依赖和 CI、部署文档与回归审查 | TEST_REPORT、REVIEW |
