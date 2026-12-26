# Agent 二进制与源码包

Linux x86_64 的 glibc 系统使用单文件二进制。OpenWrt 和 Alpine/musl 使用同一套 Agent 源码。节点运行要求见 [节点运行与故障处理](agent-runtime.md)，升级、回执和回滚见 [Agent 版本与升级](agent-versioning-and-upgrade.md)。

## 一次准备完整发布目录

在 Linux 构建环境中安装 Bash、Python 3.11 或更高版本、binutils 和 Docker。Docker 需要支持运行 `linux/amd64` 容器。构建机若使用其他 CPU 架构，需要已配置对应的模拟能力。构建用的 Python 按 `PYTHON_BIN`、项目 `.venv/bin/python`、系统 `python3` 的顺序选择。

在仓库根目录执行以下命令。它们生成本地产物，不会推送镜像。

```bash
scripts/agent/prepare-release-assets.sh
python3 scripts/agent/verify-release-assets.py dist/controller-agent-releases --current
```

`dist/agent/` 是构建缓存。`dist/controller-agent-releases/` 是供主控读取的独立目录，包含 `manifest.json`、下列文件及各自的 `.sha256`。表中的版本号取自 `packages/link42_common/version.py`。

| 文件 | 用途 |
| --- | --- |
| `link42-agent-linux-x64` | 便于本地分发的固定文件名 |
| `link42-agent-linux-x64-<version>` | 清单中的 `linux-x64` |
| `link42-agent-linux-x64-glibc2.31-<version>` | 默认构建的 glibc 平台别名 |
| `link42-agent-source.tar.gz` | 清单中的 `openwrt-source`，供 OpenWrt 和 Alpine 使用 |

控制器根据清单将公开下载名映射到实际文件。API 的固定版本下载仅支持当前清单列出的版本，缓存中的旧文件不会随新镜像发布。自行维护多平台、多版本发行目录时，请与自动生成目录分开保存。单独检查历史清单可省略 `--current`。

镜像构建始终使用 `--current`。该模式要求清单只包含工作区的当前版本，核对协议、源码归档和构建指纹，并检查固定文件名、版本化通用条目及指定的 glibc 别名。各份 x64 文件的大小和 SHA-256 必须一致，每个文件还需有匹配的校验文件。选择 `linux-x64` 时不生成 glibc 别名。

## 构建选项

```bash
# 默认用兼容容器单独生成二进制和清单
scripts/agent/build-x64.sh

# 生成源码包，已有同一批源码的二进制清单时追加源码条目
scripts/agent/build-source.sh

# 只需源码时，可指定单独目录，无需先构建二进制
scripts/agent/build-source.sh ./dist/openwrt-only

# 忽略现有二进制缓存，输出到指定目录
REBUILD_AGENT_RELEASES=1 scripts/agent/prepare-release-assets.sh ./dist/checked-releases
```

指定输出目录可使用绝对路径，或相对调用者当前目录的路径。请提供专用目录。已有无关文件、符号链接或与缓存目录重叠时，准备流程会拒绝覆盖。旧版清单缺少源码指纹时，先执行 `prepare-release-assets.sh` 重新构建整套资源。

### Linux x64 兼容性

默认使用 `python:3.11-slim-bullseye` 和 PyInstaller 6.22.3。容器只读挂载本次构建的 Python 模块快照，构建工具在容器中安装。生成后用 `readelf` 检查启动程序引用的 glibc 版本，并核对构建环境的 glibc 版本。默认平台名 `linux-x64-glibc2.31` 要求这两项都不高于 2.31。发布前仍需在目标平台的隔离环境验证启动和升级，静态检查无法证明全部动态依赖都可用。

可以用 `LINK42_AGENT_BUILD_IMAGE` 指定受信任且具备相应 Debian 软件源的构建镜像。若使用较新的发行版，需要据实设置 `LINK42_AGENT_PLATFORM=linux-x64-glibcX.Y`，并评估已有节点的最低要求。`LINK42_AGENT_PLATFORM=linux-x64` 只生成通用条目，不检查 glibc 基线。旧 Debian 节点报告 `GLIBC_x.y not found` 时，请恢复默认兼容构建并强制重建。

本机模式仅适用于已准备好的 Linux x86_64 构建环境。建议使用独立虚拟环境，不要在运行主控的环境里临时安装打包工具。

```bash
(
  set -eu
  python3 -m venv .venv
  .venv/bin/python -m pip install 'pyinstaller==6.22.3'
  export LINK42_AGENT_BUILD_MODE=local
  scripts/agent/prepare-release-assets.sh
  .venv/bin/python scripts/agent/verify-release-assets.py dist/controller-agent-releases --current
  SKIP_PREPARE_AGENT_RELEASES=1 IMAGE_NAME=link42/controller:local scripts/controller/build-image.sh
)
```

上例最后一步需要 Docker，只准备和校验 Agent 时可省去镜像构建。手动分步操作时，准备资源、执行 `--current` 和跳过准备构建镜像都要使用同一组 `LINK42_AGENT_BUILD_MODE`、`LINK42_AGENT_BUILD_IMAGE` 和 `LINK42_AGENT_PLATFORM`。主控构建脚本会加载 `scripts/release.env`，独立的 Agent 准备与校验命令只读取进程环境。出现 `stale Agent build inputs (build_key)` 时，先检查这些变量及构建脚本是否变化。要采用新的构建输入，请重新准备资源。

### 源码包与完整性

- 仅打包 `apps/agent/agent_entry.py` 和 `link42_agent`、`link42_common`、`link42_wireguard` 包内的 Python 模块。保留嵌套插件，忽略隐藏目录与字节码缓存。不要在包目录保存带凭据的本地 Python 模块。
- 归档按路径排序，统一时间戳、属主和文件权限。内容相同且压缩工具链相同时可复现。不同构建环境验证时比较解压后的规范归档，避免压缩库差异影响判断。PyInstaller 二进制不承诺逐字节可复现。
- 源码包最多 10,000 个文件，文件内容总量不超过 64 MiB。单个发布资源上限为 512 MiB，清单上限为 2 MiB。构建与升级均检查 SHA-256 和大小。摘要可识别损坏，不能证明发布者身份。正式分发应使用可信构建环境和 HTTPS。
- 缓存复用检查输入源码内容、平台、构建模式、镜像设置、构建脚本与现存二进制摘要。更换未改名的基础镜像、编译工具或本地 Python 环境后，用 `REBUILD_AGENT_RELEASES=1`。

## 在节点安装

将示例主控地址和节点 ID 替换为面板显示的值。请先确认主控证书与安装器来源。交互安装使用终端提示输入令牌，避免把令牌写入命令历史或进程参数。

```bash
controller=https://controller.example
(
  umask 077 && installer=$(mktemp /tmp/link42-agent.XXXXXX) &&
  trap 'rm -f "$installer"' 0 && trap 'exit 1' HUP INT TERM &&
  code=$(curl -qfsS --max-redirs 0 --globoff --proto '=https' \
    --connect-timeout 15 --max-time 120 --max-filesize 1048576 \
    -o "$installer" -w '%{http_code}' "$controller/sh/link42-agent.sh") &&
  [ "$code" = 200 ] && [ -s "$installer" ] &&
  sudo env LINK42_SERVER_URL="$controller" LINK42_NODE_ID=1 LINK42_AGENT_TOKEN_PROMPT=1 sh "$installer"
)
```

无人值守安装可将上例中的 `LINK42_AGENT_TOKEN_PROMPT=1` 换成 `LINK42_AGENT_TOKEN_FILE=/root/link42-agent.token`。文件仅含一行令牌，属主为 root，权限设为 0400 或 0600。令牌文件、终端提示和旧版显式令牌变量只能选其一。覆盖安装可保留已有节点凭据，并用 `LINK42_AGENT_VERSION` 指定清单中的版本。

Linux 单文件模式仍需系统 WireGuard 工具及相应服务管理器。OpenWrt 使用 UCI、procd、`ifup` 和 `ifdown`，以 root 操作时移除 `sudo`。Alpine/OpenRC 使用 `wg-quick`。源码模式需要 Python 3.9 或更高版本的标准库，含 SSL 和 IDNA 编码支持。默认源码位于 `/opt/link42-agent/src`，启动入口为 `/usr/local/bin/link42-agent`，凭据保存在 `/etc/link42/agent.env`。

上例退出后会清理临时文件。如需卸载，可用另行保存并核验的安装器执行 `sudo sh /path/to/link42-agent.sh uninstall`。这会停止 Agent 并删除它的服务、程序、凭据及默认受管中间层资源。需要保留中间层时改用 `sudo env LINK42_KEEP_MIDDLEWARE=1 sh /path/to/link42-agent.sh uninstall`。卸载保留 WireGuard 配置。更多资源地址见 [主控托管安装脚本与资源](agent-public-deployment.md)。
