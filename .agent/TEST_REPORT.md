# 验证记录

## 原版 240c450

- 独立检出中通过 npm ci 安装 180 个包，Vitest 18 个文件共 113 项通过，tsc 和 Vite 生产构建成功。入口 JS 390.54 kB、CSS 91.68 kB，按 Vite 原始体积计。
- Python 3.13.5，原工作区依赖，pytest 选择 not runs_artifact，872 项通过，125 项排除，23.19 秒。Starlette 发出测试客户端依赖弃用警告。
- Playwright Chromium 在回环端口访问打包 Web 与真实 FastAPI。tests/browser_workflows.py 七项通过，19.33 秒。每项独立临时 SQLite，节点和密钥生成使用测试替身。无实机部署。
- 仅检查工作区执行要求允许的路径。已搜索本地技能、工具和插件目录，未找到 hyperv-test-executables 与对应 SYSTEM broker。

## 集成中间记录

- 独立 Python 虚拟环境使用更新的依赖复跑原版，872 项通过，125 项产物测试排除。相同依赖运行初版重构的测试，1015 项通过，125 项排除。两轮均有 Starlette 测试客户端依赖提示。
- 首版 tsc 和 Vite 生产构建成功。Chromium 回环端口访问真实静态资源及 API，原有七项浏览器工作流加两组临时截图检查通过，共 26.86 秒。截图观测和可重复的正式回归分开计数。
- 08:49 UTC，临时干净 Python 环境的主套件 1159 通过，125 产物测试排除，25.89 秒。全局单测防护开启。mypy 校验 124 个源文件无误，Ruff 基础检查通过。Vite 构建与 24 文件 146 项前端测试通过。
- 原有 7 项回环端到端流程在 Chromium、Firefox、WebKit 均通过。新增 tests/visual_workflows.py 三项覆盖 320 至 1920 像素、明暗模式、动效关闭、键盘、监测字段保留、任务分页/筛选和隐私。首轮在 Chromium 通过。临时 axe-core 检查八个界面状态，所选 WCAG 2.0/2.1 A、AA 和最佳实践规则无自动违规报告。npm audit 返回 0 已知漏洞。记录针对各次被测构建，最终版本另行全量复核。
- 09:06 UTC，Python 3.9.25 标准库节点代码专项 386 通过，16 产物测试排除。监测读写和目标切换专项 25 项在优化前、优化后各通过一次。Web 表单补充测试后 Vitest 24 个文件 149 项通过，生产入口 JS 368.61 kB。
- 发布与运维。Dockerfile 两个资源来源均通过 BuildKit --check。仅构建不执行项目脚本的 agent-tools、controller-wheel、runtime-base、web-build 阶段成功，主控 wheel 离线解析所有依赖通过 pip check。Compose config、actionlint、ShellCheck 通过。未运行完整容器和安装程序。
- 节点 Python 3.9.25 专项扩展到 400 通过，24 项产物排除。Python 3.11 环境的 PyInstaller 6.22.3 生成 x86-64 ELF 9,531,792 字节，使用 readelf 和归档目录静态核对。未启动该文件，不代表已验证旧版 glibc 或实机兼容性。
- 77d8462 干净检出，Python 3.11.18 与 3.12.16 新虚拟环境安装 wheel + dev/browser 并检查依赖。各 1295 通过，163 产物测试排除，耗时 21.90 与 21.54 秒。3.12 运行基础依赖按 deploy/controller.lock 约束。另以 -o pythonpath="" + LINK42_TEST_DISTRIBUTION=1 确认从安装路径加载主控，真实 Chromium 登录、改密、原凭据失效、配置保留、两次 ASGI 启停通过，4.35 秒。
- 三浏览器复测，原版流程、表单、视觉检查和 axe-core 共 19 项，Chromium 47.51 秒、Firefox 69.83 秒、WebKit 62.27 秒各全过。布局覆盖 320 至 1920 像素。剪贴板读取限 Chromium。早期并行运行时见超时和两处交互错误，已确认原因并顺序重跑。
- 旧库专项，以独立 Python 3.12 环境依次运行 legacy_database_baseline::test_record_database、legacy_database_roundtrip、legacy_database_baseline::test_restore_database，三次各一项通过。原版 16 表 48 行、12 项任务、4 条样本，核对旧凭据、密钥验证、迁移事务中断及重试、归档与恢复。详见 [兼容性记录](../docs/database-compatibility.md)。
- 09:26 UTC Python 3.12 覆盖率检查 1321 项通过，163 产物测试排除，45.93 秒。按语句及分支综合计算为 85%。Node 24 全新依赖安装后 Web 测试 149 项通过。09:32 UTC 优化轮询后专项 198 通过，密钥生成、IPv6 双节点 HTTP 及双端生命周期 22 项通过。测试交叉核对两端公钥与任务归属，并检查日志、任务摘要、数据库文件不出现私钥和预共享密钥明文。
