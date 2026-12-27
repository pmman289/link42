# SQLite 升级与回退验证

主控 0.7.0 可以原地升级 0.6.34 的 SQLite 数据库。这里的兼容性验证使用原提交 `240c45025391ada38aaae4a2291eaa90970cef54` 创建的隔离样本。它覆盖主控的存储、鉴权、配置渲染、任务与拓扑逻辑，不启动服务、安装器或节点程序。

## 部署前先保留回退点

1. 确认旧主控实际使用的 `LINK42_DATABASE_URL`、`LINK42_CONFIG_DIR` 和挂载卷。新建空卷会创建另一套管理员和密钥。切换 Compose 项目名、卷名或绑定目录时，先核实目标仍指向原数据。
2. 暂停新的管理操作，等正在执行的任务完成并上报后，停止所有主控实例。保留旧版镜像或源码、配置、数据库的一致离线副本。若存在尚未合并的 WAL，必须一并保存与数据库匹配的文件，不能只复制主文件。
3. 单独保存原主密钥。非空的 `LINK42_MASTER_KEY` 优先，其次是 `LINK42_MASTER_KEY_FILE` 指定的文件，最后才是配置目录下的 `master.key`。只保存数据库无法恢复已加密的 WireGuard 密钥、变更计划和任务内容。
4. 在与真实节点断开的副本上先验证升级。为原库、临时快照、上一次自动备份和迁移期间的写入预留磁盘空间。确认主控进程对数据目录有写入和创建锁文件的权限。

## 识别升级结果

启动时先检查版本、迁移历史和已有加密标记。需要升级时，主控在同一目录中使用 SQLite 备份接口生成快照，再替换 `<数据库主文件名>.previous-version.db`。例如 `controller.sqlite` 对应 `controller.previous-version.db`。自动快照的权限为 `0600`，仅保留最近一次。快照也会转换旧的敏感明文字段，因此请保留独立的原版离线副本。

在隔离副本上用只读连接核对以下结果。正常重启应保持已有记录和自动快照不变。

| 检查项 | 0.7.0 预期结果 |
| --- | --- |
| `PRAGMA integrity_check` | 仅返回 `ok` |
| `PRAGMA foreign_key_check` | 无行 |
| `SELECT revision, name FROM link42_schema_revisions ORDER BY revision` | 依次为 `1 legacy_schema`、`2 monitor_targets_and_tasks`、`3 legacy_timestamps`、`4 connection_cleanups`、`5 node_controller_url` 和 `6 agent_upgrade_batches` |
| `SELECT value FROM system_settings WHERE key='controller_version'` | `0.7.0` |
| 旧链路的 `link_monitors.target_changed_at` | 初始为 `NULL`，保留原监测历史。更换目标后汇总按新边界计算 |
| 任务索引 | 包含 `ix_agent_tasks_status_id` 和 `ix_agent_tasks_plan` |
| `agent_upgrade_batches` | 从第 5 版结构首次升级时新表为空，历史单节点任务保持原状。已使用批量功能的快照需核对 `active_slot = 1` 的计划，恢复后主控会接续处理。 |
| `nodes.agent_controller_url` | 旧节点均为 NULL，沿用主控全局地址。若部署时曾单独指定其他地址，按节点实际配置补录，避免升级指向错误的源 |
| `connection_cleanups` | 升级后初始为空。新版同步删除的任务仅在未完成期间保留引用，历史任务不会自动重放 |

再核对站点设置、既有管理员登录、节点 ID、连接两端、计划状态、未完成任务和监测历史。更早版本的库可能带有重复记录。迁移遇到需要合并或移除的冲突行时会创建 `link42_legacy_conflicts`，其中包含原表、原行号、原因和加密的原始记录。遇到冲突时先核对实际生效的配置，避免盲目重放任务。

**若升级失败**，保持停写并封存现场。缺失或错误密钥应先恢复原密钥，切勿重设。需要回退时，使用匹配的旧主控、离线副本、配置和原密钥在独立目录恢复。不要让旧主控直接打开升级后的库，也不要把两个时点的数据库与 WAL 混用。先隔离节点验证登录和数据，再核对快照之后发生过的部署和外部状态，避免重复执行已完成的任务。数据库回退不会撤销已在节点生效的操作。

## 复现 0.6.34 → 0.7.0 → 0.6.34 验证

在包含原提交的仓库根目录，使用 Bash 和已安装本项目开发依赖的 Linux Python 环境。两个文件需显式指定，三次 pytest 独立运行，防止进程内的引擎、模型注册表或主密钥缓存跨版本复用。前后两次只从临时目录导入旧版 Python 包。所有测试都保留 `tests/conftest.py` 对外部进程和网络的限制。

```bash
(
  set -euo pipefail
  LEGACY_CASE=$(mktemp -d /tmp/link42-legacy-XXXXXXXXXXXX)
  LEGACY_CHECKOUT=$(mktemp -d /tmp/link42-source-XXXXXXXXXXXX)
  readonly LEGACY_CASE LEGACY_CHECKOUT
  export LEGACY_CASE LEGACY_CHECKOUT PYTHONDONTWRITEBYTECODE=1
  trap 'rm -r -- "$LEGACY_CASE" "$LEGACY_CHECKOUT"' EXIT
  git archive 240c45025391ada38aaae4a2291eaa90970cef54 \
    apps/api/link42_api packages/link42_common packages/link42_wireguard \
    | tar -x -C "$LEGACY_CHECKOUT"

  python -m pytest -q -m 'not runs_artifact' --tb=short \
    tests/legacy_database_baseline.py::test_record_database -rP
  python -m pytest -q -m 'not runs_artifact' --tb=short \
    tests/legacy_database_roundtrip.py
  python -m pytest -q -m 'not runs_artifact' --tb=short \
    tests/legacy_database_baseline.py::test_restore_database
)
```

运行期间使用随机生成的测试密钥和凭据。交接目录必须是本用户独占的 `0700` 临时目录，文件为 `0600`，且必须带有匹配本次运行和原提交的夹具标记。测试会清除继承的应用配置，核对源码摘要和实际导入位置，只在新建临时目录中打开 SQLite。交接包与测试密钥都必须在验证后清理，不得用生产凭据或真实库替换它们。

### 各步骤检查什么

- **原版建库**使用原版 `on_startup()`、ORM、认证和业务处理函数，在 16 张业务表写入 48 行。样本含两个节点、IPv4 与 IPv6 地址、受管 WireGuard 和 udp2raw、GRE、手动配置与导入候选、端口台账、一个已确认并完成的部署计划、12 项任务、Looking Glass 权限与查询、两个监测目标及四条成功或失败的样本。WireGuard 密钥由进程内密码库生成，代替调用外部 `wg`。节点上报均为测试输入。
- **新版升级**先尝试缺失密钥和错误密钥，检查源文件、正确密钥及既有备份未被改写。随后在结构、版本和完整性校验完成但事务尚未提交时注入异常，核对原库与自动备份的结构和数据。重试升级并再次启动，对 47 行旧业务记录按主键排序，逐列解密后比较各表摘要。单独核对主控版本行和新增列。比较同一观察时刻的拓扑、监测汇总及全部 WireGuard 配置渲染结果，验证登录和旧令牌。按原查询仍有效的时间验证两个节点领取五项就绪任务，另六项依赖任务仍在等待。
- **原版恢复**分别从原始离线副本和新版自动快照启动 0.6.34 的数据库初始化流程，重新验证每张表、配置、拓扑、账户和令牌。此处验证的是已有加密标记且结构正常的 0.6.34 样本。更早版本、历史冲突和损坏数据由 [结构迁移测试](../tests/test_schema_revisions.py) 与 [敏感字段迁移测试](../tests/test_storage_migration.py) 分别覆盖。
