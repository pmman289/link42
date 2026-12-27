# Link42 测试指南

从仓库根目录运行以下命令。先按改动范围复现问题，再运行常规回归和相关专项。完整的 CI 入口见 [Verification](../.github/workflows/security.yml)，各次执行的版本、结果及未验证范围见[验证记录](../.agent/TEST_REPORT.md)。

## 按执行环境选择用例

**直接运行 `pytest` 会执行安装器、脚本和二进制用例。** 浏览器、跨版本迁移、性能和稳定性测试还需要显式指定文件。

| 目标 | 执行环境与边界 |
| --- | --- |
| 单元、API、数据库和节点逻辑 | 在干净的开发环境选择 `-m 'not runs_artifact'`。使用临时 SQLite、模拟的节点操作和回环 TLS。少数 `python_helper` 用例在带超时的子解释器中运行内联 Python 单测。 |
| Web 联调 | [Python Playwright](#用浏览器验证页面与主控接口) 访问打包页面与回环 HTTP 主控。浏览器真实处理 Cookie 和请求，节点与任务回执由测试夹具提供。 |
| 安装器、升级脚本、打包产物和完整镜像 | CI 的 `artifacts` 作业使用一次性托管环境。工作区内按隔离规则将被测程序提交给 Hyper-V SYSTEM broker。 |
| 节点服务与数据面 | 只用[授权的独立实验环境](../scripts/real-e2e/README.md)。这些操作可能写入网络配置、修改接口或启动系统服务。 |

工作区要求使用 `hyperv-test-executables` 时，向 broker 提交规范产物路径，默认断网。仅明确需要网络时使用获准的网络配置。broker 或虚拟机不可用时，记录受阻用例，保留其余检查结果，禁止改在宿主机运行。

使用专用检出和全新虚拟环境，排除旧的 `.env`、部署环境变量、业务数据库、凭据及运行卷。[测试夹具](../tests/conftest.py) 在导入主控前设置临时库、配置目录与测试密钥，并拦截意外的进程和外部连接。它只保护相应测试，无法替代系统隔离。新增会运行被测程序的用例应标记 `@pytest.mark.runs_artifact`，整份文件都符合时可用 `pytestmark = pytest.mark.runs_artifact`。

## 常规回归

以下示例使用 Linux、Bash、Python 3.12 和 Node.js 24。依赖安装、包构建和依赖审计可能访问软件源，请在获准的构建环境中完成。CI 另用 Python 3.11、3.12、3.13 分别安装 `.[dev]` 验证主套件。

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --require-hashes --only-binary=:all: -r deploy/controller.lock
python -m pip install '.[dev]' pip-audit
python -m pip check
npm ci --prefix apps/web
```

```bash
python -m ruff check apps packages tests scripts
python -m mypy
python -m build --wheel
python -m pytest -q -m 'not runs_artifact'
python -m pytest --collect-only -q -m runs_artifact
npm test --prefix apps/web
npm run build --prefix apps/web
git diff --check
git diff --cached --check
```

确认 Ruff、mypy、wheel 构建、pytest、Vitest、TypeScript 和 Vite 分别成功。`--collect-only` 只列出待隔离执行的用例。CI 还运行以下检查，脚本用途见[脚本索引](../scripts/README.md)。

```bash
bash scripts/security/scan-secrets.sh
bash scripts/check-shell-syntax.sh
shellcheck scripts/security/scan-secrets.sh scripts/release-all.sh deploy/sh/link42-agent.sh \
  udp2raw_sh/udp2raw.sh scripts/agent/*.sh scripts/controller/*.sh scripts/lib/release.sh
docker compose --env-file /dev/null -f deploy/docker-compose.yml config --quiet
docker buildx build --check -f Dockerfile.controller .
pip-audit --require-hashes --disable-pip -r deploy/controller.lock
npm audit --prefix apps/web --audit-level=high
```

## 按改动定位回归

下表文件均在 `tests/` 下。单独指定文件仍保留标记筛选，例如复查手动 Peer 的部署计划和任务回执。

```bash
python -m pytest -q -m 'not runs_artifact' -x --tb=short \
  tests/test_api_workflows.py::test_http_manual_peer_plan_and_task_roundtrip
```

| 改动 | 优先检查的用例 | 关键行为 |
| --- | --- | --- |
| 登录、权限与反代 | `test_security.py`、`test_web_sessions.py`、`test_control_permissions.py`、`test_control_proxy.py` | 限流、过期和撤销、Cookie 与 CSRF、第三方查询隔离 |
| API 与兼容性 | `test_api_workflows.py`、`test_openapi_compatibility.py`、`test_operations.py` | 节点注册、任务领取与回报、旧路径及字段兼容、任务摘要脱敏 |
| 地域归并 | `regions.test.ts`、`nodeForms.test.ts`、`networkOverview.test.ts`、`topology/graph.test.ts` | 城市和别名匹配、旧地域原值保留、目录与拓扑分组一致、隧道计数和示意图排布 |
| 节点与任务 | `test_node_retirement.py`、`test_polling_transactions.py`、`test_task_lifecycle.py`、`test_agent_transport.py` | 退役影响、并发领取、超时与重复回执、TLS 断连后的恢复 |
| 手动配置与导入 | `test_point_to_point_rules.py`、`test_wireguard_lifecycle.py`、`test_import_scans.py`、`test_import_paths.py` | 单 Peer、AllowedIPs、默认 `Table = off`、空监听端口、改名、重复扫描、撤销观察记录和覆盖确认 |
| 双端连接与中间层 | `test_connection_paths.py`、`test_wireguard_keys.py`、`test_managed_link_lifecycle.py`、`test_middleware_instances.py` | IPv4 与 IPv6、WireGuard 与 GRE、两端角色、实例归属、任务顺序和部分失败 |
| 监测和节点插件 | `test_monitoring.py`、`test_control_monitoring.py`、`test_port_inventory.py`、`test_bird_changes.py` | 目标切换、丢包与迟到样本、端口登记、BIRD 文件版本和回退 |
| 节点平台和升级 | `test_agent_system.py`、`test_node_runtime*.py`、`test_openwrt_network.py`、`test_upgrade_rollback.py` | 能力门禁、凭据与文件权限、未确认回执、配置备份、失败恢复 |
| Agent 批量升级 | `test_agent_upgrade_batches.py`、`test_upgrade_batch_http.py`、`test_upgrade_migration_export.py`、`upgrades/model.test.ts` | 预检快照、分组投递、并发重试、失败暂停、停止与恢复、重启回执、管理权限及迁移文件内容 |
| 部署与安装 | `test_install_contract.py`、`test_release_contract.py`、`test_controller_downloads.py`、`test_lab_contract.py` | 模板、发布清单、文件摘要、下载权限和实验清理范围 |

复查 OpenWrt 源码版的最低 Python 版本时，使用独立的 Python 3.9 虚拟环境，只安装 pytest 8。显式列出节点测试文件。`test_node_runtime_contract.py` 还导入主控模型和 SQLAlchemy，由 Python 3.11 及以上的主套件执行。

```bash
agent_venv=$(mktemp -d)
python3.9 -m venv "$agent_venv"
"$agent_venv/bin/python" -m pip install 'pytest>=8,<9'
"$agent_venv/bin/python" -m pytest -q -m 'not runs_artifact' \
  tests/test_agent_system.py tests/test_agent_file_safety.py \
  tests/test_gre_recovery.py tests/test_openwrt_network.py tests/test_wireguard_recovery.py \
  tests/test_service_recovery.py tests/test_bird_platform.py \
  tests/test_node_runtime.py tests/test_node_runtime_files.py \
  tests/test_node_runtime_ports.py tests/test_node_runtime_upgrade.py \
  tests/test_upgrade_rollback.py tests/test_wireguard_parser.py tests/test_udp2raw_wrapper.py
```

## 用浏览器验证页面与主控接口

使用上文的 Python 3.12 环境。CI 在 Ubuntu 安装 `fonts-noto-cjk`，通过 Playwright 安装浏览器和系统依赖。`--with-deps` 会调用系统包管理器，应在可丢弃的构建环境中使用。已预装依赖时可省略该选项。无需另起 Vite、主控或 Agent。

```bash
python -m pip install '.[dev,browser]'
python -m playwright install --with-deps chromium firefox webkit
npm ci --prefix apps/web
npm run build --prefix apps/web
```

```bash
(
  set -e
  for engine in chromium firefox webkit
  do
    LINK42_TEST_BROWSER="$engine" LINK42_TEST_DISTRIBUTION=1 \
      python -m pytest -q -m 'not runs_artifact' -o pythonpath="" \
      tests/browser_*.py tests/visual_workflows.py
  done
)
```

`-o pythonpath=""` 关闭 pytest 的源码路径注入。`LINK42_TEST_DISTRIBUTION=1` 让首次安装用例检查主控来自当前安装环境。修改后端后重新安装包，修改 Web 后重新构建。只复测一个引擎时将循环列表缩为该引擎。已有兼容 Chromium 时可通过 `LINK42_TEST_CHROMIUM` 指定其绝对路径。旧的 [Node 手写脚本](../scripts/e2e/README.md) 使用独立的 npm 运行环境。

| 文件 | 复核范围 |
| --- | --- |
| `browser_bootstrap.py` | 从空目录初始化、错误密码、首次登录、改密、旧会话失效和重启回读 |
| `browser_upgrade_batches.py` | 多选和确认、旧名单冲突、暂停和关闭后恢复、回执推进、停止、旧节点迁移文件下载与无障碍验证。只模拟 Agent 回执，下载物不执行。 |
| `browser_workflows.py`、`browser_web_forms.py` | 首个节点、令牌与安装命令分离、退役、连接与监测、手动部署、导入确认、并发编辑和退出登录 |
| `browser_plugins.py` | IPv6 及 ICMP 中间层、扫描与主动登记端口、BIRD 草稿和校验 |
| `browser_accessibility.py`、`visual_workflows.py` | 本地 axe-core 扫描、键盘导航、明暗主题、任务中心、320 至 1920 像素宽度下的越界检查 |
| `browser_motion.py` | 登录地球绘制与暂停、聚焦时沿线移动一次、减少动态效果、键盘聚焦、混合链路状态、星形拓扑的标签避让、全屏切换与离屏暂停 |
| `browser_topology.py` | 19 节点 27 条链路的地域拟合和按连接布局、宽屏覆盖范围与节点间距、全屏拖动后刷新和调整窗口、最小缩放下的 IP 与延迟、部分隧道故障与恢复、分组保存、逐跳查看、拖动还原、48 节点跨页查询、96 节点 384 条链路的定位与取景、五种视图的窄屏和无障碍检查 |
| `browser_regions.py` | 添加和编辑节点时单选地域、搜索与取消、触控点选与键盘操作、旧值保留、分组自动切换、浏览分组无写入、320 至 1440 像素下的卡片与连接数量避让 |

如需留图，在循环中为每个引擎单独设置 `LINK42_SCREENSHOTS`，指向本轮的私有空目录。视觉和插件用例会将选定页面保存为 PNG。自动越界和 axe-core 检查无法判断所有视觉问题和辅助技术体验。改动相关页面时，用合成数据补做以下检查。

- **布局与键盘**　在 850 和 851 像素宽度间切换，检查长名称、IPv6 标签和拓扑控件是否遮挡。用键盘逐层关闭弹窗，确认焦点回到触发控件。
- **拓扑**　连续拖动同一节点，延迟第一次保存响应。确认最后一次位置生效，切换全屏后仍一致。还原自动布局后刷新，旧位置不应再出现。
- **并行线路**　在「异常」中选择同一对节点中不可达的接口，确认正常备线不会遮住故障。放大到 120% 以上，检查两条线的详情分别对应各自的接口。缩小到最低比例，核对节点、地址和读数仍在，只有手动点击「分组」才切换到汇总。
- **地域拟合**　使用上海、广州、重庆、东京、香港、欧洲和一条自定义旧地域，确认内地在香港上方、欧洲居左、日本居右，未识别地点单独显示。在全网面板和全屏间切换两种布局，确认旧地域和手动坐标都未被修改。
- **监测**　用含丢包与尖峰的 20,000 条样本检查方向键读数。快速切换时间窗并延迟前一次请求，确认曲线和摘要都对应最后选择的窗口。
- **失败与重试**　让首次读取设置或连接详情返回 503，检查重试入口。确认空表单不会覆盖未加载的数据，迟到的响应不会打开已关闭的弹窗，保存期间追加的草稿不会丢失。

## 迁移、并发与稳定性

- 日常回归中的 `test_schema_revisions.py` 与 `test_storage_migration.py` 检查结构修订、冲突和敏感字段。跨版本验证需有原提交 `240c450`，按 [SQLite 升级与回退](database-compatibility.md) 在三个独立进程中依次运行原版建样本、新版升级和原版恢复。只用合成数据，保留各阶段对密钥、事务失败和数据一致性的断言。
- [性能基准](performance.md) 分开测量工作流与批量监测。对比时保持依赖、样本规模和硬件一致，记录 SQL 次数、延迟分布、吞吐和波动。进程内耗时不包含真实网络和节点执行。
- [稳定性验证](stability.md) 在当前源码上持续发起并发请求，检查任务、回执、连接归还和资源回收。用独立的 pytest 进程运行，确保 `BENCH_SOURCE` 未指向其他版本。

```bash
python -m pytest -s -q -m 'not runs_artifact' tests/benchmark_workflows.py
python -m pytest -s -q -m 'not runs_artifact' tests/benchmark_monitor_batches.py
LINK42_STABILITY_SECONDS=300 python -m pytest -s -q -m 'not runs_artifact' tests/stability_workflows.py
```

## 产物与部署验收

1. 在获准的隔离环境中复现 CI 的 `artifacts` 作业。`python -m pytest -q -m runs_artifact` 执行被测脚本与产物，`docker build --file Dockerfile.controller --tag link42/controller:ci .` 从干净检出构建镜像。核对跳过原因。构建完成后仍需验证启动。
2. [发布前验收](release-build-and-push.md#在推送前验收) 设置 `VERIFY_ONLY=1` 可避免推送，仍会运行测试并启动临时容器。确认 `/api/health`、`/api/ready` 返回 200，匿名请求 `/api/auth/me`、`/api/agent/releases` 返回 401，公开安装资源可匿名下载。在独立部署演练中另查匿名访问 `/api/metrics` 返回 401。首次登录从私有初始凭据文件读取，见[运维手册](operations-notes.md#首次登录)。
3. [隔离实验](../scripts/real-e2e/README.md) 另行验证单机两节点或双机数据面。预先声明测试接口，核对两端心跳、任务结果、实际连通性及停止和清理后的状态。按[中间层说明](connection-middleware-plugins.md) 检查 udp2raw 服务端口与转发端口、OpenWrt 入口区域、mimic 运行能力与共享网卡上的其他实例。`LINK42_AGENT_DRY_RUN=1` 仍会读取状态并回报任务，变更预览成功会返回 `failed` 和 `error_code=dry_run`，详见[演练模式](agent-runtime.md#演练模式)。

## 失败定位与记录

先使用失败的 pytest 用例 ID 和原筛选条件重跑。浏览器失败时核对实际导入的包、本轮 `apps/web/dist`、浏览器版本和中文字体。接口异常时保留请求时间、状态码与 `X-Request-ID`，按[故障排查](operations-notes.md#巡检与故障排查) 关联日志，写入结果不明时先核实任务状态。修复后增加回归断言并重跑相关组合。

记录提交、环境、命令、通过、失败、跳过、被筛除及受阻范围。将模拟回执、浏览器联调、真实节点和部署演练分开说明。分享截图与日志前先脱敏，不提交临时库、初始凭据、主密钥、令牌、配置正文或构建缓存。
