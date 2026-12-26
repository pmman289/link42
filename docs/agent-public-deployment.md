# 从自己的主控安装和升级节点

适用 Link42 0.7.0，兼容 0.6.34 安装器写入的环境文件。Agent 与独立 UDP2RAW 菜单都从自己的主控获取安装资源。节点安装依赖时还需访问系统软件源，mimic 的安装使用官方 GitHub 发布资源。

## 准备主控

1. 使用包含安装资源的主控镜像，或按 [Agent 构建](agent-binary-build.md) 准备源码部署的发布目录。
2. 在系统设置中填写节点能够访问的 HTTP(S) 地址。可用域名、IPv4 或带方括号的 IPv6，例如 `https://panel.example.com:8443`、`https://[2001:db8::42]:8443`。不要包含用户名、密码、路径前缀、查询参数或片段。
3. 将 `/sh/`、`/res/` 和 `/api/` 直接反代到同一主控。禁止返回登录页、浏览器质询或 SPA 兜底。安装器下载程序和摘要时拒绝重定向。避免单独缓存 latest 文件或摘要。
4. 正式部署使用节点信任的 HTTPS 证书，私有 CA 需预先导入。HTTP 保留给既有环境，无法保护令牌或安装脚本的传输。资源和摘要由同一主控提供，SHA-256 仅用于核对文件完整性。

源码部署在仓库根目录保留 `deploy/sh/link42-agent.sh`、`udp2raw_sh/udp2raw.sh` 和 `udp2raw_sh/udp2raw_bin/`。准备好编译依赖、Python 环境和主控配置。若由主控同时提供面板，先在 `apps/web` 执行 `npm ci && npm run build`，再回到仓库根目录执行以下命令。

```bash
scripts/agent/prepare-release-assets.sh
export LINK42_AGENT_RELEASE_DIR="$PWD/dist/controller-agent-releases"
export LINK42_INSTALL_ASSET_DIR="$PWD"
export LINK42_WEB_DIST_DIR="$PWD/apps/web/dist"
uvicorn link42_api.main:app --host 127.0.0.1 --port 8000 --no-access-log
```

若静态面板由独立服务器提供，省略 `LINK42_WEB_DIST_DIR`。该命令只监听回环地址，节点通过同源反向代理访问。主控运行目录、配置及代理设置见[运维手册](operations-notes.md)。

使用自定义服务名时，安装目录、环境文件与程序必须属于该实例。升级器核实服务进程及目标路径，失败会保留恢复依据。同机实例仍共享网络接口、路由和服务，实际限制和锁文件见[节点运行说明](agent-runtime.md)。

## 准备节点

| 目标 | 安装方式和依赖 |
| --- | --- |
| glibc Linux x86_64 / amd64 | 使用主控提供的 x64 版本，要求系统 glibc 满足该资产的构建要求。安装器支持 systemd、OpenRC。 |
| Alpine 或其他 musl 环境 | 使用源码包，需要 Python 3.9 及以上的标准库、SSL、IDNA 和 WireGuard 工具。 |
| OpenWrt | 使用源码包及 UCI/procd，需要 `uci`、`ifup`、`ifdown`、`/etc/rc.common`。安装器适配 opkg 和 apk，并检查 Python 拆分包。 |
| 其他 glibc 架构 | 当前公共安装入口没有对应的预编译程序。不要强行使用 x64 资产。 |

下载下方脚本前先准备 `curl` 和 CA 证书。离线传入经核验的脚本时，安装器可以先从系统软件源安装依赖。下载资源还需 `sha256sum`。缺少 curl 时可用支持 `--max-redirect=0` 的 wget，常见精简版 wget 不支持此选项。OpenWrt 若缺少 curl，可先按系统版本使用 `opkg update && opkg install ca-bundle curl` 或 `apk update && apk add ca-bundle curl`。

## 首次安装

在主控新建节点，复制对应平台的命令和单独显示的令牌。下面的命令仅作示例，替换主控地址和节点 ID。运行后，安装器会从当前终端读取令牌，不回显输入。令牌不会出现在这条命令或 shell 历史中。精简系统缺少 `stty` 或会话没有控制终端时，请使用下方令牌文件方式。

```bash
controller='https://panel.example.com:8443'
(
  umask 077 && installer=$(mktemp /tmp/link42-agent.XXXXXX) &&
  trap 'rm -f "$installer"' 0 && trap 'exit 1' HUP INT TERM &&
  code=$(curl -qfsS --max-redirs 0 --globoff --proto '=https' \
    --connect-timeout 15 --max-time 120 --max-filesize 1048576 \
    -o "$installer" -w '%{http_code}' "$controller/sh/link42-agent.sh") &&
  [ "$code" = 200 ] && [ -s "$installer" ] &&
  sudo env LINK42_SERVER_URL="$controller" LINK42_NODE_ID=42 LINK42_AGENT_TOKEN_PROMPT=1 sh "$installer"
)
```

OpenWrt 请以 root 身份执行，去掉 `sudo`。受控测试环境明确使用 HTTP 时，将主控地址协议改成 `http://`，同时将 `--proto '=https'` 改为 `--proto '=http'`。以下示例都沿用同一主控地址。

命令在子 shell 内创建私有临时文件，禁止读取默认 curl 配置、展开 URL 和跟随重定向。下载成功且 HTTP 状态为 200、文件非空时才执行，退出时清理脚本。请事先核对主控地址和证书。需要先审阅内容时，可通过受信渠道取得安装脚本，检查后再使用下方本地文件方式。

无人值守部署使用预先通过受信渠道交付的令牌文件。文件需由 root 所有，权限为 `0400` 或 `0600`，只能有一个硬链接，路径中不得包含符号链接。内容为一行令牌，可以有一个结尾换行。文件由调用方保管，安装器不会删除它。

```bash
sudo env LINK42_SERVER_URL="$controller" LINK42_NODE_ID=42 \
  LINK42_AGENT_TOKEN_FILE=/root/link42-token sh /path/to/link42-agent.sh
```

兼容已有的 `LINK42_AGENT_TOKEN` 环境变量入口。三种显式输入方式只能选一种。避免将真实令牌直接拼进 `sudo env` 参数、脚本日志或工单。若令牌已意外暴露，请在主控轮换并重新覆盖安装。服务启动仍需读取令牌，默认保存在权限为 `0600` 的 `/etc/link42/agent.env`。

## 覆盖升级与回退

优先在主控查看节点的 [升级计划和回执](agent-versioning-and-upgrade.md)。需要人工覆盖时，安装器可以从已有服务和环境文件恢复主控地址、节点 ID、令牌、目录及轮询参数。已登记的安装目录和程序路径必须保持一致。其他显式传入的值优先，使用自定义服务名时请一并传入 `LINK42_AGENT_SERVICE_NAME`。不要同时发起主控自升级和人工覆盖。

```bash
(
  umask 077 && installer=$(mktemp /tmp/link42-agent.XXXXXX) &&
  trap 'rm -f "$installer"' 0 && trap 'exit 1' HUP INT TERM &&
  code=$(curl -qfsS --max-redirs 0 --globoff --proto '=https' \
    --connect-timeout 15 --max-time 120 --max-filesize 1048576 \
    -o "$installer" -w '%{http_code}' "$controller/sh/link42-agent.sh") &&
  [ "$code" = 200 ] && [ -s "$installer" ] &&
  sudo env LINK42_SERVER_URL="$controller" LINK42_AGENT_VERSION=0.7.0 sh "$installer"
)
```

指定版本必须存在于主控发布清单中。省略 `LINK42_AGENT_VERSION` 默认使用 latest。准备升级前另行备份 `agent.env`、服务定义、现有程序或源码、WireGuard 和 GRE 配置。私密文件的备份应保持相同的访问限制。

- 默认安装目录为 `/opt/link42-agent`，程序为 `/usr/local/bin/link42-agent`，服务名为 `link42-agent`。可用 `LINK42_INSTALL_DIR`、`LINK42_AGENT_BIN`、`LINK42_ENV_DIR` 和 `LINK42_AGENT_SERVICE_NAME` 指定独立位置。服务名以 ASCII 字母或数字开头，余下字符只接受字母、数字、点、下划线和连字符，总长不超过 64。
- 安装器先校验下载大小、摘要和版本，再停止旧服务。安装失败会尝试恢复源码、程序、服务、环境文件以及原启用和运行状态。系统包管理器的改动不会被回滚。
- 遇到断电、强制终止或回滚失败，先确认当前没有安装进程，保留安装目录下的 `.rollback.*`、`.src.bak` 和 `.link42-install.lock`。从备份核对并恢复原来的 `bin`、`env`、`loader`、`unit` 和 `src`，重新加载服务定义并核对旧版本。确认恢复成功后再清理残留锁和备份。不要直接删除整个安装目录。
- 随仓库提供的 `deploy/systemd/link42-agent.service` 使用默认程序和环境文件路径。旧版手写服务若使用 `/opt/link42/.venv/bin/python`，应先迁移到已安装的可执行文件，或保留自己的 `ExecStart` 并将凭据迁至受限环境文件。

## 检查安装

先核对 `/usr/local/bin/link42-agent --version`，再根据平台检查 `systemctl is-active link42-agent.service`、`rc-service link42-agent status` 或 `/etc/init.d/link42-agent status`。最后在主控核对节点的版本、心跳时间和真实连接状态。安装时的服务检查无法判断主控认证是否成功。更多说明见 [节点运行与故障处理](agent-runtime.md)。

## 卸载

```bash
(
  umask 077 && installer=$(mktemp /tmp/link42-agent.XXXXXX) &&
  trap 'rm -f "$installer"' 0 && trap 'exit 1' HUP INT TERM &&
  code=$(curl -qfsS --max-redirs 0 --globoff --proto '=https' \
    --connect-timeout 15 --max-time 120 --max-filesize 1048576 \
    -o "$installer" -w '%{http_code}' "$controller/sh/link42-agent.sh") &&
  [ "$code" = 200 ] && [ -s "$installer" ] &&
  sudo sh "$installer" uninstall
)
```

可使用保存的脚本离线执行 `sudo sh /path/to/link42-agent.sh uninstall`。卸载不需要传入令牌。若服务使用自定义名称，应传入相同的 `LINK42_AGENT_SERVICE_NAME`。没有可识别的环境文件时会保留未核实的安装内容。

卸载默认清理 Link42 管理的中间层，保留 WireGuard、GRE 配置及安装目录内的其他文件。mimic 只移除标记的受管段落，保留用户过滤器。需要保留全部中间层时使用 `sudo env LINK42_KEEP_MIDDLEWARE=1 sh /path/to/link42-agent.sh uninstall`。节点本地卸载与主控里的节点退役分开执行。

## 独立 UDP2RAW

```bash
(
  umask 077 && installer=$(mktemp /tmp/link42-udp2raw.XXXXXX) &&
  trap 'rm -f "$installer"' 0 && trap 'exit 1' HUP INT TERM &&
  code=$(curl -qfsS --max-redirs 0 --globoff --proto '=https' \
    --connect-timeout 15 --max-time 120 --max-filesize 1048576 \
    -o "$installer" -w '%{http_code}' "$controller/sh/udp2raw.sh") &&
  [ "$code" = 200 ] && [ -s "$installer" ] &&
  sudo env LINK42_SERVER_URL="$controller" sh "$installer" install
)
```

安装后使用 `udp2raw-menu`。该命令保留安装时的主控地址，每次运行都会重新下载菜单脚本。改用其他主控时需重新安装菜单。规则保存在 `/etc/udp2raw/server` 和 `/etc/udp2raw/client`，权限为 `0600`。高级参数支持单引号、双引号和反斜线转义。变量、命令替换及通配符按字面量处理。请将旧配置中的动态表达式改成实际值。

独立安装与 Agent 默认共用 `/usr/local/bin/udp2raw`。安装器在检测到独立配置或菜单时会保留该程序。UDP2RAW 程序的 `-k` 参数仍可能被有权查看进程信息的用户看到。请限制节点本地访问和日志导出。

## 主控公开资源与旧配置

| 无需 Web 登录的路径 | 内容 |
| --- | --- |
| `/sh/link42-agent.sh`、`/sh/udp2raw.sh` | 两个安装入口 |
| `/res/link42/link42-agent-linux-x64`、`/res/link42/link42-agent-source.tar.gz` | latest 对应的二进制和源码包 |
| `/res/link42/<version>/<filename>` | 指定版本资产 |
| `/sh/udp2raw_bin/<filename>` | 白名单中的 UDP2RAW 二进制 |

以上二进制和源码包路径均可追加 `.sha256` 获取摘要。管理接口 `/api/agent/releases` 需要登录，UDP2RAW 的 Agent API 仍要求节点凭据。验证发布目录可执行 `python3 scripts/controller/verify-downloads.py "$controller" 0.7.0`，版本替换为清单里的实际 latest。

自 0.6.27 起，旧的 `LINK42_AGENT_INSTALL_SCRIPT_URL`、`LINK42_AGENT_RES_BASE_URL`、`LINK42_RES_BASE_URL`、`UDP2RAW_BASE_URL`、`UDP2RAW_BIN_DIR_URL` 与 `UDP2RAW_SCRIPT_URL` 不再决定下载地址。改用自己主控提供的最新脚本即可，无需为本次安装器迁移改动数据库。
