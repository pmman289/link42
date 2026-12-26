# Agent 构建脚本

从仓库根目录生成完整发布目录并检查与当前源码的一致性。

```bash
scripts/agent/prepare-release-assets.sh
python3 scripts/agent/verify-release-assets.py dist/controller-agent-releases --current
```

- `build-x64.sh` 构建 Linux x64 单文件程序，默认使用 amd64 兼容容器。设置 `LINK42_AGENT_BUILD_MODE=local` 可使用本机 Linux x86_64 工具链。
- `build-source.sh [输出目录]` 生成可复现的 OpenWrt 与 Alpine 源码包。默认缓存中若已有二进制清单，要求其来源与本次源码一致。也可指定独立空目录只输出源码包和摘要。
- `prepare-release-assets.sh [输出目录]` 检查 `dist/agent` 中的二进制缓存，补齐源码包，并将校验通过的文件发布到独立目录。默认输出为 `dist/controller-agent-releases`。指定 `REBUILD_AGENT_RELEASES=1` 可强制重新编译。
- `verify-release-assets.py <目录>` 兼容旧版多版本清单。加 `--current` 会核对当前版本、协议、源码归档与构建指纹，并拒绝清单之外的文件。

下载入口由主控提供。文件清单、平台选择与运行要求见 [Agent 构建指南](../../docs/agent-binary-build.md)。制作主控镜像见 [发布指南](../../docs/release-build-and-push.md)。
