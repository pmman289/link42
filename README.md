# Link42

Link42 是管理 Linux 和 OpenWrt 节点间 WireGuard、GRE 点对点链路的 Web 控制台。

在 DN42、家庭网络、实验室或小型多机房内网中，你可以集中查看节点和链路状态，生成并下发双端配置，也可以先导入已有 WireGuard 配置做观察，再决定是否接管。

## 界面预览

以下截图使用演示数据。网络概览汇总在线节点和受管链路，点击「需关注」可以查看有波动或不可达的链路。桌面端可直接搜索左侧节点，手机上从顶部「节点列表」进入。

![网络概览与受管链路](docs/assets/readme/link42-dashboard.png)

拖动节点可以保存布局。点击拓扑中的连线可打开配置，在「链路监测」中选择探测方向可查看延迟趋势和丢包情况。

![夜间模式下的全屏拓扑](docs/assets/readme/link42-topology.png)

在受管 WireGuard 连接的「中间层」中启用 udp2raw，可选择 ICMP/ICMPv6 作为外层传输模式。

![udp2raw ICMP 配置](docs/assets/readme/link42-icmp-link.png)

节点插件中的端口台账支持扫描占用、按端口或用途搜索，以及直接编辑用途。

![端口台账](docs/assets/readme/link42-port-inventory.png)

## 主要功能

- 多节点管理：查看节点在线状态、Agent 版本、系统能力和地域分组。
- 受管连接支持 WireGuard 和 GRE。Link42 可生成双方 WireGuard 密钥、Peer 和 Endpoint 配置，并向两端下发。
- 现有配置导入：扫描节点上的 `wg-quick` 配置，先作为观察记录导入，再决定是否接管。
- 拓扑视图：按受管连接生成拓扑图，支持拖拽保存位置和全屏查看编辑。
- 链路监测支持按协议、状态和节点筛选受管链路，分方向查看延迟、抖动和丢包。单端连接可在节点详情中查看。
- 中间层支持：受管连接可启用 `udp2raw` 或 `mimic`。
- OpenWrt 支持：OpenWrt 节点通过 UCI/procd 管理 WireGuard。
- 数据保护：删除默认只删面板记录，不会直接删除节点上的 WireGuard 配置；版本升级时会保留上一个数据库备份。

## 快速开始

准备一个主控目录：

```bash
sudo mkdir -p /opt/link42/data /opt/link42/config
```

主控 `0.6.26` 起会自动创建 SQLite 数据库的父目录。较早版本首次挂载空目录时，需先执行上面的建目录命令，否则可能因 `unable to open database file` 退出。已有数据请保留原目录，仅补建缺少的子目录。

启动主控：

```bash
docker run -d \
  --name link42 \
  --restart unless-stopped \
  -p 8000:8000 \
  -v /opt/link42:/link42 \
  pmman/link42:latest
```

打开面板：

```text
http://<主控IP>:8000
```

首次启动会自动生成登录密码，在宿主机读取权限受限的引导文件：

```bash
sudo cat /opt/link42/config/initial-admin-password
```

该文件权限为 `0600`；修改管理员密码后会被自动删除。容器日志只记录文件位置。

登录后建议先进入“设置”，确认主控访问地址，例如：

```text
http://192.168.1.10:8000
```

这个地址会写进节点 Agent 的安装命令里，节点必须能访问它。

## 接入第一台节点

1. 在面板里添加节点，填写名称、地域和入口地址，确认主控地址可从节点访问。
2. 在“节点已创建”窗口选择 Linux 或 OpenWrt，复制 Agent 安装命令。窗口关闭后无法再查看原令牌，丢失时可在节点设置中轮换令牌，并更新节点上的凭据。
3. 到节点机器上执行安装命令。
4. 等节点显示「在线」后，就可以创建或导入 WireGuard 配置。

安装命令大致长这样，将两处主控地址替换为自己的地址，实际请以面板生成的为准。安装脚本与 Agent 资源均由自己的主控提供：

```bash
curl -fsSL http://controller:8000/sh/link42-agent.sh | sudo env \
  LINK42_SERVER_URL='http://controller:8000' \
  LINK42_NODE_ID='1' \
  LINK42_AGENT_TOKEN='l42agent_xxx' \
  sh
```

Agent 会安装依赖、写入 `/etc/link42/agent.env`，并注册为系统服务。卸载 Agent：

```bash
curl -fsSL http://controller:8000/sh/link42-agent.sh | sudo sh -s -- uninstall
```

卸载 Agent 不会删除已有 WireGuard 配置。

Alpine/musl 系统会自动使用源码包方式安装 Agent，避免 glibc 二进制在 Alpine 上出现文件存在但执行时报 `not found` 的问题。

## 常见使用流程

### 创建两台受管节点之间的连接

1. 确认两台节点都已安装 Agent 并在线。
2. 打开其中一台节点，点击「创建受管连接」，选择 WireGuard 或 GRE。
3. 选择对端节点，填写双方接口名、隧道地址和入口地址。如果使用 WireGuard，还需核对双方的「经对端路由」（AllowedIPs）。
4. 保存后 Link42 会生成双方配置，并下发启动任务。

受管连接适合 Link42 完整管理两端配置的场景。创建、修改、启动、停止、删除都会按双端整体处理。

### 导入已有 WireGuard 配置

1. 在节点页面点击“扫描现有 wg-quick”。
2. 对扫描到的配置点击“导入”。
3. 导入后它只是观察记录，不会修改节点文件。
4. 需要交给 Link42 管理时，再选择“接管导入配置”或“导入为受管连接”。

接管前会生成部署计划。只有确认计划后，Agent 才会写入节点配置。

### 删除配置

删除时默认只删除 Link42 面板记录，保留节点上的 WireGuard 配置文件和服务。

只有勾选“同时删除节点上的 WireGuard 配置文件和服务”时，Link42 才会下发节点清理任务。未接管的导入观察记录始终只删除面板记录。

### 退役永久离线的节点

在节点列表或拓扑图中点击离线节点，选择「查看退役选项」。核对即将移除的配置、未完成任务和受影响的对端，输入完整节点名称后点击「确认退役」。如果节点重新上线或关联资源发生变化，主控会拒绝旧确认。

退役会撤销 Agent 令牌，删除主控中的本端配置、监测历史、端口记录和任务。其他节点上的受管连接会转为单端配置。主控不会下发停机或删除文件的命令，请自行检查对端隧道、路由和中间层服务。如果设备还能恢复使用，请保留节点，避免丢失原有管理记录。

## 数据目录

推荐把整个 `/link42` 持久化到宿主机目录：

```text
/link42/data    SQLite 数据库和运行数据
/link42/config  站点配置、上传 logo 等配置文件
```

如果使用上面的 `docker run`，宿主机目录就是：

```text
/opt/link42/data
/opt/link42/config
```

升级前请先停止主控写入，保存 `/opt/link42/data` 的一致副本和站点配置，并单独保管原主密钥。使用 `LINK42_MASTER_KEY` 或 `LINK42_MASTER_KEY_FILE` 时，需要备份实际生效的密钥。

主控在升级或首次迁移敏感字段时仅保留一份自动 SQLite 备份。自动备份也会使用新的字段存储格式。若需回退旧版，请配合旧版镜像恢复升级前自行保存的数据、配置和密钥。详见[审查记录和升级说明](docs/review-and-refactoring.md#升级与回退)。

## 升级

```bash
docker pull pmman/link42:latest
docker stop link42
docker rm link42
docker run -d \
  --name link42 \
  --restart unless-stopped \
  -p 8000:8000 \
  -v /opt/link42:/link42 \
  pmman/link42:latest
```

如果你用 Compose，也可以参考 [deploy/docker-compose.yml](deploy/docker-compose.yml)。

## OpenWrt 节点

OpenWrt 节点通过 UCI/procd 管理 WireGuard，不依赖 `/etc/wireguard/*.conf` 或 `wg-quick`。

需要注意：

- OpenWrt 节点不支持 `wg-quick` 文件导入扫描。
- OpenWrt 作为 udp2raw server 时，Link42 不会自动修改 firewall zone，需要手动放行 udp2raw server 监听端口。
- OpenWrt 上的中间层能力取决于 Agent 上报的能力和平台支持情况。

## udp2raw 和 mimic

受管连接可以启用连接中间层。

`udp2raw` 适合把 WireGuard UDP 封装成 faketcp/udp/icmp 的场景。它是 client -> server 的单向封装，server 侧必须能被 client 访问。udp2raw 的地址参数必须填写 IP 字面量，不能填域名。

`mimic` 用于 Linux 网卡层透明处理 WireGuard 流量。启用 mimic 时，双方都必须填写真实 Endpoint 和 WireGuard ListenPort；mimic filter 也要求 IP 字面量。mimic 目前不支持 OpenWrt，需要非 OpenWrt Linux、systemd、kernel > 6.1，并完成 mimic 安装检测。

## 离线迁移镜像

导出镜像：

```bash
docker pull pmman/link42:latest
docker save pmman/link42:latest | gzip > link42-latest.tar.gz
```

目标机器导入并运行：

```bash
gunzip -c link42-latest.tar.gz | docker load
docker run -d \
  --name link42 \
  --restart unless-stopped \
  -p 8000:8000 \
  -v /opt/link42:/link42 \
  pmman/link42:latest
```

## 常用环境变量

主控容器：

```text
LINK42_DATABASE_URL=sqlite:////link42/data/link42.db
LINK42_CONFIG_DIR=/link42/config
LINK42_WEB_DIST_DIR=/opt/link42/web
LINK42_AGENT_OFFLINE_AFTER_SECONDS=60
LINK42_SQLITE_BUSY_TIMEOUT_MS=5000
LINK42_LOGIN_CONCURRENCY=8
LINK42_WEB_SESSION_IDLE_SECONDS=28800
LINK42_WEB_SESSION_ABSOLUTE_SECONDS=604800
LINK42_TRUSTED_PROXY_CIDRS=127.0.0.1/32
# Uvicorn forwarded headers must trust the same direct proxy addresses.
FORWARDED_ALLOW_IPS=127.0.0.1
LINK42_CORS_ALLOWED_ORIGINS=
```

主控会在配置目录生成 `master.key`，用于加密 WireGuard 密钥和任务敏感内容。备份数据库时必须同时单独备份该文件，但不要把它和数据库放进同一个公开归档。反向代理部署只有在 `LINK42_TRUSTED_PROXY_CIDRS` 明确包含代理地址后，主控才会采用代理传入的真实来源 IP。

Agent：

```text
LINK42_SERVER_URL=http://主控地址:8000
LINK42_NODE_ID=节点ID
LINK42_AGENT_TOKEN=节点Token
LINK42_WIREGUARD_DIR=/etc/wireguard
LINK42_AGENT_DRY_RUN=0
LINK42_POLL_INTERVAL=5
LINK42_HTTP_TIMEOUT=10
LINK42_HEARTBEAT_TIMEOUT=5
LINK42_POLL_JITTER=0.2
LINK42_COMMAND_TIMEOUT=5
LINK42_AGENT_VERSION=latest
```

## 开发

首次开发时创建虚拟环境并按锁文件安装前端依赖。

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e ".[dev]"
npm ci --prefix apps/web
```

常用检查：

```bash
.venv/bin/python -m pytest -q -m "not runs_artifact"
npm test --prefix apps/web
npm run build --prefix apps/web
git diff --check
```

以上检查覆盖 Python 单元测试、进程内工作流、前端测试和生产构建。浏览器与主控的联测需另行运行，见[浏览器测试步骤](docs/testing-guide.md#用浏览器验证页面与主控接口)。默认 pytest 还包含标记为 `runs_artifact` 的用例，会执行安装器、脚本或二进制。请在符合工作区隔离要求的环境中运行这部分用例，详见[测试指南](docs/testing-guide.md#按执行环境选择用例)。

构建主控镜像：

```bash
scripts/controller/build-image.sh
```

构建和发布说明见 [docs/release-build-and-push.md](docs/release-build-and-push.md)。

## 目录结构

```text
apps/api/        主控后端
apps/web/        Web 面板
apps/agent/      节点 Agent
packages/        共享代码和 WireGuard 解析/渲染逻辑
deploy/          Docker Compose、systemd、安装脚本
scripts/         构建、发布和测试脚本
docs/            架构、测试、发布和交接文档
```
