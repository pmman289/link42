# 验证记录

## 原版 240c450

- 独立检出中通过 npm ci 安装 180 个包，Vitest 18 个文件共 113 项通过，tsc 和 Vite 生产构建成功。入口 JS 390.54 kB、CSS 91.68 kB，按 Vite 原始体积计。
- Python 3.13.5，原工作区依赖，pytest 选择 not runs_artifact，872 项通过，125 项排除，23.19 秒。Starlette 发出测试客户端依赖弃用警告。
- Playwright Chromium 在回环端口访问打包 Web 与真实 FastAPI。tests/browser_workflows.py 七项通过，19.33 秒。每项独立临时 SQLite，节点和密钥生成使用测试替身。无实机部署。
- 仅检查工作区执行要求允许的路径。已搜索本地技能、工具和插件目录，未找到 hyperv-test-executables 与对应 SYSTEM broker。
