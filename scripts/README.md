# Link42 脚本索引

表中的脚本路径相对于 `scripts/`，命令从仓库根目录运行。日常回归和浏览器联调从[测试指南](../docs/testing-guide.md) 开始。主控镜像包含 Web、API、安装脚本、Agent 和 udp2raw 资源，节点从自己的主控下载。

## 检查与实验

| 入口 | 用途与边界 |
| --- | --- |
| [security/scan-secrets.sh](security/scan-secrets.sh) | 扫描 Git 暂存区和已跟踪工作树中的 Link42 令牌格式。匹配时只显示文件名。未跟踪文件、历史记录和其他凭据仍需另行检查。 |
| [check-shell-syntax.sh](check-shell-syntax.sh) | 通过 `bash scripts/check-shell-syntax.sh` 调用。以首行选择 `bash -n` 或 `sh -n`，检查已跟踪和未忽略的新增 `.sh` 文件。 |
| [e2e/](e2e/README.md) | 旧版 Node Playwright 辅助脚本，只运行维护人提供的 JavaScript。当前 CI 使用 [Python Playwright](../docs/testing-guide.md#用浏览器验证页面与主控接口)。 |
| [smoke-real-local.sh](smoke-real-local.sh) 与 [real-e2e/](real-e2e/README.md) | 单机双节点冒烟和双机实验。会启动真实进程并操作系统网络。仅在专用、可丢弃的隔离实验环境使用。 |

工作区中的被测脚本、安装器和二进制按[隔离要求](../docs/testing-guide.md#按执行环境选择用例) 执行。只想验证页面时，无需运行实验脚本或接入真实节点。

## 构建与发布

| 目标 | 入口与实际影响 |
| --- | --- |
| 准备 Agent 资源 | [agent/](agent/README.md) 的 `prepare-release-assets.sh` 生成 `dist/controller-agent-releases`。`verify-release-assets.py` 加 `--current` 校验本次源码、清单及文件。 |
| 构建本地镜像 | [controller/build-image.sh](controller/build-image.sh) 自动准备并校验 Agent 资源。`SKIP_PREPARE_AGENT_RELEASES=1` 只跳过准备，保留校验。 |
| 验收或发布 | [release-all.sh](release-all.sh) 转交 [controller/publish-dockerhub.sh](controller/publish-dockerhub.sh)。默认执行测试、构建、临时空卷验收，随后推送目标标签和 `latest`。 |
| 快捷推送 | [controller/push-image.sh](controller/push-image.sh) 默认构建并推送一个标签，省略测试和空卷验收。 |
| 导出或核对下载 | [controller/](controller/README.md) 的 `export-image.sh` 将已有镜像写入 tar 文件，可能替换同名文件。`verify-downloads.py` 访问指定主控检查公开资源和摘要。 |

在获准的隔离构建环境中，以下两条命令按目标任选其一。第一条只构建。第二条还会运行含产物用例的默认 pytest，启动临时容器，验证登录、清单与匿名下载。两者都可能拉取构建依赖，均不推送镜像。

```bash
IMAGE_NAME=link42/controller:local scripts/controller/build-image.sh
VERIFY_ONLY=1 LOCAL_VERIFY=1 SKIP_VERIFY=0 IMAGE_REPO=link42/controller scripts/controller/publish-dockerhub.sh
```

**测试发布流程时显式设置 `VERIFY_ONLY=1`。** 仅设置 `PUSH_LATEST=0` 仍会推送指定标签。发布需单独授权，并先核对仓库和标签。

发布脚本通过 [lib/release.sh](lib/release.sh) 读取可选的 `scripts/release.env`。它是会执行命令的受信任 Bash 文件。参考 [release.env.example](release.env.example) 自行配置，已设置的环境变量优先。使用当前用户或 root 拥有的普通文件，禁止组和其他用户写入，不存放凭据。双机实验使用[独立配置](real-e2e/README.md#双机配置)，按字面量读取。

[构建与验收指南](../docs/release-build-and-push.md) 包含干净检出构建、推送及离线导出流程。[运维手册](../docs/operations-notes.md) 说明新装、备份、迁移和回退。
