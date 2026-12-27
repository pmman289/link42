# Link42

Link42 帮助维护 DN42、家庭实验室和小型多机房网络的运营者，在同一个 Web 控制台管理 Linux 与 OpenWrt 节点的 WireGuard 和 GRE 点对点链路。

从网络概览找出异常链路，按方向查看丢包与延迟，再到任务中心核对哪一端收到了配置。节点上的 Agent 主动连接主控申请任务，无需给每台机器开设管理端口。隧道流量由两端节点直接处理。

[新装主控](#新装主控) · [接入节点](#接入节点) · [升级与回退](#从旧版升级) · [部署手册](docs/operations-notes.md) · [开发与验证](#开发与验证)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme/link42-topology.png">
  <img src="docs/assets/readme/link42-dashboard.png" alt="Link42 网络概览。拓扑标出链路延迟和丢包率，下方列表按状态显示受管连接。">
</picture>

「全网」默认展示节点名称、地址和链路延迟。进入全屏或改变窗口大小时，节点会利用空白自动拉开间距。缩小到最低比例仍能看到所有节点。密集图中，正常链路优先显示延迟，异常链路保留故障提示。悬停或用 Tab 聚焦连线可查看详细读数。左下角的眼睛按钮可以隐藏或恢复指标。

在节点资料里选择一个地域，或沿用已能识别的旧名称。识别到多个大区或同一大区内的多个地点时，全网默认按[地域拟合](docs/assets/readme/link42-topology.png)排布。图中上北下南、左西右东，区域大小随节点数量调整。未识别的地点单独列为「未定位」。也可以在「全网布局」里切换为「按连接布局」。

悬停或用 Tab 聚焦节点即可突出相邻线路。单击有连接的节点或按空格[锁定它的直连关系](docs/assets/readme/link42-topology-focus.png)，再点「只看直连」可以沿着对端逐跳查看。按 Enter 打开详情，按 Esc 取消锁定或返回全网。

- **找故障**　「异常」逐条列出不可达和波动的链路，点击可定位到具体接口。同一对节点之间有多条隧道时，即使备线正常也能找到断开的那一条。
- **查两端**　「矩阵」可以直接选择两个节点。空白代表没有受管直连，×2 代表两条链路。点有连接的格子可回到全网定位。
- **看全局**　点击「分组」可查看汇总。识别出至少两个不同的地域组时，默认[按地域归并](docs/assets/readme/link42-region-groups.png)，否则按连接关系分组。点选一个组即可查看成员、组内和跨组链路。也可按运营商或自定义标签查看，这两项在「编辑分组标签」中填写，按账号保存在当前浏览器中。

拖动节点后，主控会保存位置。全屏、缩放和切换视图都会保留这些坐标。要重新自动排列，可以点「还原拓扑」并确认清除已保存的位置。

高亮时沿线出现一次光点，帮助辨认连接的两端。光点的方向和速度与实际流量无关。在登录页、账户菜单或拓扑工具栏可以暂停动效。浏览器会记住选择。开启系统的「减少动态效果」后，界面自动静止。

截图取自本仓库的浏览器回归环境，使用测试节点与文档地址。另见[手机直连视图](docs/assets/readme/link42-mobile.png)、[双端连接设置](docs/assets/readme/link42-icmp-link.png)和[端口台账](docs/assets/readme/link42-port-inventory.png)。

## 新装主控

当前源码版本为 **0.7.0**，Agent 通信协议为 **1**。下面从本地检出构建。已有数据库或历史数据卷时，先读[升级与回退](#从旧版升级)，避免误启动空库。

准备 Linux、Docker Engine、BuildKit 和 Docker Compose 插件。默认构建同时制作 Linux x64 Agent，构建机需支持 `linux/amd64` 构建阶段。首次构建需要获取基础镜像、系统包、Python 和 npm 依赖。

在仓库根目录执行以下命令。

```bash
docker compose -f deploy/docker-compose.yml config --quiet
docker compose -f deploy/docker-compose.yml up -d --build
docker compose -f deploy/docker-compose.yml ps
curl -qfsS --noproxy '*' --max-time 5 --retry 15 --retry-connrefused --retry-delay 2 \
  http://127.0.0.1:8000/api/ready
```

返回 `{"status":"ready"}` 后，在主机本地访问 [控制台](http://127.0.0.1:8000/)。默认只将端口发布到主机回环地址。远程首次登录可经 SSH 本地转发。读取新库随机生成的初始密码时，只使用未录屏、未采集输出的私密终端。

```bash
docker compose -f deploy/docker-compose.yml exec controller cat /link42/config/initial-admin-password
```

1. 使用初始账号 `pmman` 登录，进入「系统设置 → 站点与账号」修改密码。重新登录后，原会话失效。
2. 配置同源 HTTPS 入口，将站点、`/api/`、`/sh/`、`/res/` 及使用中的第三方接口转发到同一主控。在设置中填写节点实际可达的主控访问地址，如 `https://panel.example.com`。仅信任直连代理的真实地址。
3. 备份主密钥和运行目录。Compose 使用 `link42-runtime` 命名卷，挂载于 `/link42`。`data/link42.db` 和 `config/` 必须成套保留。不要用 `docker compose down -v` 执行普通升级。

也可使用 [systemd 安装](docs/operations-notes.md#systemd-新装)或[离线导入已验证镜像](docs/release-build-and-push.md)。[环境模板](deploy/controller.env.example)列出了日志、代理、会话、资源和路径设置。

## 接入节点

1. 点击「添加节点」，填写名称、主控地址及可供其他节点连接的 IPv4 或 IPv6 入口地址，地域可选。在手机上先进入「节点列表」。
2. 保存后分别复制安装命令与一次性显示的节点令牌。在目标节点核对主控地址与脚本来源，运行安装命令，在终端提示时输入令牌。令牌遗失后可轮换，旧令牌将失效。
3. 节点上线后打开节点详情，确认版本、平台、服务管理器及已上报的能力，再安排配置变更。安装时填入的主控地址会保存在该节点，供轮换令牌和升级使用。清空后继承系统地址，编辑本身不会重写主机上的配置。

添加或编辑节点时，在[「节点地域」列表](docs/assets/readme/link42-region-picker.png)选一个地点即可。列表优先显示已用地点，支持搜索地名、英文名和常用缩写。广州、深圳会归入「内地」，东京、大阪会归入「日本」。

旧节点无需重填。`HK`、`Hong Kong` 和「香港」会一起显示，原值保持不变。未收录的名称如「家庭网络」按原名分组，留空的节点归入「未设置地域」。要查看合并前的分组，在拓扑的「分组」里选「按原始地域」。

常见 Linux x64 环境可用单文件 Agent。OpenWrt、Alpine 等环境使用源码包，需 Python 3.9 及以上和相应系统组件。请先核对[平台条件、依赖、凭据传递与卸载](docs/agent-public-deployment.md)。生产节点使用受信任的 HTTPS。预先配置恢复通道，避免修改当前管理连接所依赖的网卡或路由。

## 管理第一条链路

| 目标 | 操作和影响 |
| --- | --- |
| 两台节点都已接入 | 打开一端的「创建受管连接」，选 WireGuard 或 GRE，确认两端接口、地址和路由。提交后会创建节点任务。GRE 需要确认风险，使用前评估外层网络信任边界。 |
| 只有一端在主控中 | 新建单端连接，填写外部对端信息。手动 WireGuard 配置可先保存，核对变更计划中的脱敏差异再确认部署。 |
| 已在使用 wg-quick | 扫描并导入既有文件，初始为「仅观察」。撤销观察会保留节点文件。接管前核对对端数量和差异，多 Peer 配置需先拆分。转双端受管会安排旧接口清理和新配置下发。 |
| 检查连通性 | 配置监测目标、间隔和保留时长，在「链路监测」切换方向和时间窗。节点在线只表示 Agent 有心跳，隧道通断要结合探测结果判断。 |
| 部署未达到预期 | 打开「任务中心」，按节点、状态、队列或任务编号核对执行顺序与时间。先定位失败步骤，再从对应连接处理。任务历史只读。若同步删除失败，可核对未清理的节点及接口名称，确认重试或放弃清理。 |
| 移除配置或退役 | WireGuard 先停止再删除，可选择清理受管文件。删除 GRE 会排队停止并清理。永久离线的节点请先查看退役影响并确认名称。退役不会卸载失联主机上的服务。 |

在「链路监测」选择方向，或从节点的连接列表点「配置监测」。新建时优先填入对端的链路本地地址。例如从 `wg-east` 探测对端的 `fe80::2/64`，目标是 `fe80::2%wg-east`，其中 `wg-east` 是发起探测的本端接口。没有可用的链路本地地址时，表单会尝试其他对端隧道地址。目标可以手动修改，保存后才生效。已有监测保持原设置。

![任务中心展示排队、执行和完成记录](docs/assets/readme/link42-tasks.png)

- [节点插件](docs/node-plugin-architecture.md)包括 BIRD 多文件编辑、校验、部署及端口台账。端口占用来自节点本机信息，需明确选择后才会登记。
- [连接中间层](docs/connection-middleware-plugins.md)说明 udp2raw 和 mimic 的适用条件、配置与恢复方式。
- [Looking Glass](docs/looking-glass-api.md)提供独立的只读令牌。节点读取和网络查询可分别授权，均覆盖当前和后续新增的全部节点。接入方可参照[调用指南](docs/looking-glass-api-usage.md)。

## 从旧版升级

先安排停写，记录当前镜像、部署项目名、实际挂载和密钥来源。备份完整数据库、配置目录及外置密钥，并在隔离目录核验副本。保留可配套恢复的旧版本。

- 主控使用单进程和本地 SQLite。新容器按 `10001:10001` 运行，旧卷需先核对权限。systemd 模板使用 `/var/lib/link42-controller`，与节点数据分开。不要把换目录和新建空库当成已完成升级。
- 首次打开受支持的旧库时，主控校验原主密钥，建立升级快照并按版本迁移。发现未知库、较新版本或密钥不匹配时停止启动。出现异常请保护现场，勿反复用空目录启动。
- 复核原账号、节点、链路、历史和任务后，在「节点列表 → [批量升级](docs/agent-versioning-and-upgrade.md#批量升级)」预检并选择节点。主控默认一次升级 1 台，确认重启后再继续，遇到失败暂停。低于 0.7.0 的 systemd Agent 及 0.6.34 及以前的 OpenWrt Agent 升至本版时，可导出 Ansible 剧本逐台迁移，也可以使用单节点安装器。保留原配置、服务名与路径。
- 发生问题时停止新版，用旧版本和升级前的整套离线副本恢复。不要让旧主控直接写新版数据库。恢复包含批量升级计划的快照前，请在隔离环境核对尚未完成的任务。

详细步骤见[停写、校验、卷恢复与回退](docs/operations-notes.md#停写与备份)、[兼容性验证](docs/database-compatibility.md)及 [Agent 升级与回滚](docs/agent-versioning-and-upgrade.md)。

## 开发与验证

推荐 Python 3.12、Node.js 24。以下命令在干净工作区安装依赖、运行受限的进程内测试并构建 Web。

```bash
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install --require-hashes -r deploy/controller.lock
python -m pip install -e '.[dev,browser]'
python -m pip check
python -m pytest -q -m 'not runs_artifact'
ruff check apps packages tests scripts
mypy
npm ci --prefix apps/web
npm test --prefix apps/web
npm run build --prefix apps/web
```

需要浏览器、迁移、产物或实机验证时，按[测试指南](docs/testing-guide.md)选择对应环境。源代码构建与回环浏览器测试无法证明真实隧道、安装器或升级重启已通过。当前重建记录见[测试报告](.agent/TEST_REPORT.md)。

[架构与数据流](docs/architecture.md) · [目录索引](docs/project-structure.md) · [关键决策](docs/project-decisions.md) · [性能对比](docs/performance.md) · [构建与发布](docs/release-build-and-push.md)
