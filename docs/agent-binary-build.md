# Agent x64 二进制构建

本文介绍 Linux x64 构建以及 OpenWrt、Alpine 的源码安装。配置和运行限制见 [节点运行与故障处理](agent-runtime.md)，版本匹配及回滚见 [Agent 版本与升级](agent-versioning-and-upgrade.md)。

当前只支持在 Linux x86_64 主机上构建 x64 Agent 单文件二进制。

Linux 单文件二进制仍会受 glibc 版本影响。不要在过新的发行版上直接用本机
Python 构建后发给旧系统运行，否则可能出现类似下面的错误：

```text
Failed to load Python shared library ... GLIBC_2.38 not found
```

默认构建脚本会使用 `python:3.11-slim-bullseye` 容器构建，让产物依赖更老的
glibc，适合 Debian 11/12 等常见服务器。

## 准备

```bash
docker version
```

## 构建

```bash
scripts/agent/build-x64.sh
```

产物：

```bash
dist/agent/link42-agent-linux-x64
```

如果明确只想使用本机 Python 构建，可以执行：

```bash
LINK42_AGENT_BUILD_MODE=local scripts/agent/build-x64.sh
```

本机构建需要先安装 PyInstaller：

```bash
.venv/bin/python -m pip install pyinstaller
```

## 运行

```bash
LINK42_SERVER_URL=http://主控地址:8000 \
LINK42_NODE_ID=节点ID \
LINK42_AGENT_TOKEN=节点Token \
LINK42_WIREGUARD_DIR=/etc/wireguard \
LINK42_AGENT_DRY_RUN=0 \
LINK42_POLL_INTERVAL=5 \
./dist/agent/link42-agent-linux-x64
```

这个二进制仍会调用宿主机上的 `wg`、`wg-quick`、`systemctl`、`rc-service`、`uci`、`ifup` 等系统命令；它只是不再要求目标机器预装 Python 包。

## 一键安装脚本

发布脚本路径：

```bash
deploy/sh/link42-agent.sh
```

预期发布 URL：

```bash
http://controller:8000/sh/link42-agent.sh
```

脚本默认从下面的资源目录下载 x64 Agent 二进制：

```bash
http://controller:8000/res/link42/link42-agent-linux-x64
```

前端展示的安装命令形如：

```bash
curl -fsSL http://controller:8000/sh/link42-agent.sh | sudo env LINK42_SERVER_URL='http://controller:8000' LINK42_NODE_ID='1' LINK42_AGENT_TOKEN='token' sh
```

一键卸载：

```bash
curl -fsSL http://controller:8000/sh/link42-agent.sh | sudo sh -s -- uninstall
```

卸载会停止并删除 Agent 服务、二进制、`/etc/link42/agent.env`，并默认清理
Link42 管理的 udp2raw 中间层服务、配置和资产。卸载不会删除 `/etc/wireguard`
下的 WireGuard 配置。

如需保留 udp2raw 中间层资产：

```bash
curl -fsSL http://controller:8000/sh/link42-agent.sh | sudo env LINK42_KEEP_MIDDLEWARE=1 sh -s -- uninstall
```

## Alpine/musl 和 OpenWrt ARM

Alpine 使用 musl libc，不能直接运行当前 glibc PyInstaller 二进制；典型表现是文件明明存在，
执行时却报 `not found`。OpenWrt ARM/aarch64 也不使用 glibc PyInstaller 二进制。

安装脚本会在检测到 Alpine/musl 或 OpenWrt UCI/procd 后下载源码包：

```text
http://controller:8000/res/link42/link42-agent-source.tar.gz
```

源码包由下面命令生成：

```bash
scripts/agent/build-source.sh
```

源码运行需要 Python 3.9 或更新版本的标准库、可用的 SSL 与 IDNA 编码支持，以及系统的 WireGuard 管理工具。OpenWrt 目标机还需以下组件。

- `uci`
- `ifup`
- `ifdown`
- `/etc/rc.common`

安装后会写入：

```text
/opt/link42-agent/src
/usr/local/bin/link42-agent
/etc/init.d/link42-agent
/etc/link42/agent.env
```

OpenWrt Agent 使用 UCI 写入 WireGuard 配置，不依赖 `/etc/wireguard/*.conf` 或
`wg-quick`。具备 OpenWrt UCI 后端的节点会报告源码自升级能力。Alpine/OpenRC
节点使用普通 Linux 的 `wg-quick` 后端，升级时使用安装器覆盖安装。
