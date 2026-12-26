# 决策记录

1. 在独立 Git 分支重建。保留 240c450 以及未经追踪的本地库和构建资产。原有可验证的解析器、适配器、测试与迁移兼容行为继续作为领域资产复用。
2. 选择 FastAPI、SQLAlchemy、Pydantic、SQLite 与 React/TypeScript。自管网络规模与现有接口适合单体，变更编程语言、加入消息中间件或要求独立数据库的代价高于收益。
3. 主控、Web 和 Agent 目标版本 0.7.0，线协议仍是 1。保留管理员、节点、第三方三类身份。没有多租户和地址池的有效需求。
4. 新增只读任务中心。运维人员要查清双端何时领取和执行，不应为此获取密钥、配置正文、命令原始输出或触发重复部署。
5. 在 SQLite 显式事务内记录有序结构版本，首次识别历史库后再迁移。自动升级备份之外仍要求保留可配合旧版本恢复的原始离线快照。参考 [SQLAlchemy 的 SQLite 事务说明](https://docs.sqlalchemy.org/en/20/dialects/sqlite.html#transactions-with-sqlite-and-the-sqlite3-driver)、[SQLite 在线备份](https://sqlite.org/backup.html) 和 [外键检查](https://sqlite.org/pragma.html#pragma_foreign_key_check)。
6. 浏览器通过临时回环地址访问真实主控与打包 Web。设备交互只以测试替身验证。依照工作区约束，不在宿主机运行被测安装器、独立脚本、CLI、Agent 或打包程序。
