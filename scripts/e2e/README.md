# 手写 Playwright 脚本（Node.js）

维护已有 JavaScript 复现脚本时使用此目录。**当前浏览器回归使用 [Python Playwright 与 pytest](../../docs/testing-guide.md#用浏览器验证页面与主控接口)**，包括 Chromium、Firefox、WebKit、视觉布局和无障碍检查。运行这些用例不需要本目录的脚本。

## 准备与运行

在获准的隔离环境中，从仓库根目录使用 Bash、Node.js 和 npm。准备步骤会下载依赖和 Chromium。若运行的是被测脚本，先遵守[工作区隔离要求](../../docs/testing-guide.md#按执行环境选择用例)。

```bash
scripts/e2e/bootstrap-playwright.sh
```

| 配置 | 默认位置 | 说明 |
| --- | --- | --- |
| `LINK42_E2E_HOME` | `~/.cache/link42/e2e` | 保存 npm 项目及 Playwright 包。缺少 `package.json` 时才创建，已有文件将用于安装。 |
| `PLAYWRIGHT_BROWSERS_PATH` | `~/.cache/ms-playwright` | Chromium 下载缓存。可能与其他 Playwright 环境共用。 |

如需自定义路径，在准备和运行前为两步导出相同的变量。只使用自己控制的目录。旧脚本按 npm 版本范围安装依赖，与 Web 锁文件和 Python 测试环境分开。

将 `CASE_FILE` 设为已审阅的手写脚本的绝对路径。入口把第一个参数作为脚本路径，其余参数原样传给脚本。

```bash
scripts/e2e/run-playwright.sh "${CASE_FILE:?请指定手写脚本的绝对路径}"
```

[运行器](run-playwright.sh) 为 Node 设置 `NODE_PATH` 和浏览器缓存路径。使用 CommonJS 文件（例如 `.cjs`）即可通过 `require("playwright")` 加载依赖。运行器不会自动构建页面、创建临时数据库、启动主控或限制脚本访问的地址。

只连接本轮回环测试站点，使用合成数据。脚本自行关闭浏览器和上下文，截图、日志保存在本轮私有目录。结束后只清理本轮创建的文件，保留共享缓存。需要复现的缺陷应在 [Python 测试套件](../../tests/) 中补充自动化断言。
