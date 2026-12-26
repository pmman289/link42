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
