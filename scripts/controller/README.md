# 主控镜像脚本

下列两条命令分别用于本地构建和完整的本地验收，均不推送。

```bash
IMAGE_NAME=link42/controller:local scripts/controller/build-image.sh
VERIFY_ONLY=1 IMAGE_REPO=link42/controller scripts/controller/publish-dockerhub.sh
```

| 脚本 | 操作 |
| --- | --- |
| `build-image.sh` | 准备并严格校验 Agent 资源，选择 Dockerfile 的 `agent-prepared` 阶段构建镜像。 |
| `publish-dockerhub.sh [tag]` | 运行测试、构建、独立空卷启动和匿名下载检查。默认会推送指定标签及 latest 并比较远端摘要。仅本地验收须设 `VERIFY_ONLY=1`。 |
| `push-image.sh [tag]` | 快捷构建并推送一个标签，包含资源校验，默认不运行测试和空卷验收。 |
| `export-image.sh [tag]` | 导出本地镜像到 `dist/controller/link42-controller-<tag>.tar` 或 `OUTPUT`。 |
| `verify-downloads.py <主控地址> <Agent版本>` | 仅下载核对主控公开的安装脚本、版本资产和摘要，不安装软件。 |

发布前确认 `IMAGE_REPO` 指向已授权的仓库。脚本读取 `scripts/release.env` 中的受信任 Bash 配置，其中的命令会执行。命令行变量优先。请勿在配置文件中存放凭据。

查看 [完整发布指南](../../docs/release-build-and-push.md) 了解环境准备、配置、非 root 运行卷权限、离线部署和常见问题。
