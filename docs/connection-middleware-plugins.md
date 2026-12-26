# 受管 WireGuard 连接中间层指南

进入在线节点的工作区，选择「创建受管连接」和 WireGuard，在「连接中间层」选择传输方式。已有受管连接可以从任一端编辑。两端需要是不同的在线节点，并且都能部署 WireGuard。每条连接最多启用一种中间层。手动 WireGuard 接口和 GRE 没有这个选项。BIRD 和端口台账见[节点插件指南](node-plugin-architecture.md)。

| 选择 | 入口和监听要求 | 部署前提 |
| --- | --- | --- |
| 不使用中间层 | 至少一端有可拨入的入口地址，另一端可留空。对外映射端口可与本机监听端口不同。 | 双方可以直接传输 WireGuard UDP 报文 |
| udp2raw | 一端运行服务端并固定 WireGuard 监听端口，另一端运行客户端。主控接管双方 Peer 的 Endpoint。 | Agent 0.2.0 及以上，双方有 `middleware.install`、`middleware.udp2raw`，使用 systemd 或 OpenWrt UCI/procd |
| mimic | 双方都要有可达的入口 IP、固定 WireGuard 监听端口和出口网卡。保留真实 Endpoint。 | Agent 0.5.2 及以上，双方安装完成并上报 `middleware.mimic`，使用符合下文条件的 Linux 系统 |

**保存会直接安排两端部署。** 创建时主控生成双方密钥和预共享密钥。提交前核对接口名、隧道地址、经对端路由、入口、监听端口与管理通道。页面显示已下发后，还需要分别确认两端任务和链路状态。

## 配置 udp2raw

### 先分清三处端口

假设从节点 A 创建连接，选择节点 B 为对端，让 B 运行服务端。下面使用文档示例地址，实际配置请换成自己的可达 IP 和空闲端口。

| 位置 | 示例值 | 由谁使用 |
| --- | --- | --- |
| A 的「客户端本地监听地址」和「客户端本地监听端口」 | `127.0.0.1:23001` | A 的 WireGuard 把加密报文发给这里。该 UDP 端口不能与 A 的 WireGuard 监听端口相同。 |
| 「客户端连接服务端 IP」和「服务端会话端口」 | `[2001:db8:2::20]:41001` | A 的 udp2raw 客户端连接 B。主控为两端设置同一个会话端口。 |
| B 的「服务端转发到 IP」和「服务端转发到端口」 | `127.0.0.1:51821` | B 的 udp2raw 解包后转给本机 WireGuard。转发端口留空时使用 B 的 WireGuard 监听端口。 |

1. 先填写双方接口和隧道地址。B 的 WireGuard 监听端口填 `51821`，A 可以不固定。需要保留的直连入口可在启用中间层前填好。
2. 选择 udp2raw，确认「启用 udp2raw」已勾选，服务端所在节点选对端。原入口地址和端口会锁定，真实传输参数在中间层区域填写。按表格分开输入地址和数字端口，IPv6 地址栏只填 `2001:db8:2::20`，Agent 会在拼接端口时补方括号。udp2raw 的地址字段只接受 IP 字面量。
3. 「服务端监听地址」用于本机绑定。若服务端在 NAT 或 EIP 后，连接 IP 填客户端实际访问的地址，监听地址填服务端网卡上的本地 IP，两者要使用同一地址族。切换服务端后重新核对转发目标。
4. 按下表选择传输模式。创建时共享密码留空，主控会生成一份供双方使用。继续编辑同一条 udp2raw 连接时留空可保留原值，填写新值会更新两端。新密码须为单行，不能含控制字符，按 UTF-8 编码最多 999 字节。管理详情只返回 `has_password` 标记。
5. 选择「创建并启动双方连接」或「保存并下发双方配置」。本例中 A 的 WireGuard Peer 指向 `127.0.0.1:23001`，B 的 Peer 不写固定 Endpoint。A 发起流量后检查双方握手和链路监测。

### 传输模式与入口防火墙

| `raw_mode` | 通配监听地址的处理 | 入口要求 |
| --- | --- | --- |
| `faketcp`，默认 | 随连接 IP 选择 `0.0.0.0` 或 `::` | 放行服务端对应的 TCP 端口 |
| `udp` | 随连接 IP 选择 IPv4 或 IPv6 通配地址 | 放行服务端对应的 UDP 端口，端口号必须与同机 WireGuard 监听端口不同 |
| `icmp` | 监听值为 `0.0.0.0` 或 `::` 时，主控改为绑定服务端连接 IP，缩小自动规则的影响范围 | IPv4 允许 ICMP Echo，IPv6 允许 ICMPv6 Echo。双方需上报 `middleware.udp2raw.icmp` |

ICMP 没有传输层端口。表单仍需「服务端会话端口」作为本地绑定和会话标识，客户端的本地 UDP 监听端口也要填写。核对两端主机、云安全组及中间网络是否允许相应的 Echo 请求和回复。OpenWrt 作为服务端时，在实际入口防火墙区域允许相应的 **Echo 请求**。

默认的 `auto_rule=true` 会给 udp2raw 传递 `-a`。Link42 不会自动开放 OpenWrt 入口区域。不要额外添加针对整个服务端口的无条件丢弃规则，这可能截断 FakeTCP 建连报文。中间层参数 `cipher_mode` 可选 `xor`、`aes128cbc`、`none`，`auth_mode` 可选 `md5`、`hmac_sha1`、`crc32`、`simple`、`none`。兼容默认值为 `xor` 和 `md5`。隧道内的加密和对端认证仍由 WireGuard 负责。

### 受管部署与独立安装

受管连接的 Agent 会按平台从主控下载 udp2raw。它使用节点身份访问 `/api/agent/plugins/udp2raw/assets/{asset_name}`，校验响应的 SHA-256 和文件长度后替换程序。安装时会尝试保留并在失败后恢复旧程序及相关 systemd 文件。正式环境应使用节点信任的 HTTPS，摘要与程序来自同一主控。

- 默认程序为 `/usr/local/bin/udp2raw`。受管配置为 `/etc/link42/middleware/udp2raw/server` 和同目录下的 `client`，按角色每个实例一行，文件权限为 `0600`。更新前按整个角色文件检查 256 KiB 上限，超限会拒绝此次写入。
- 新写入的实例参数包含 `--log-level 3`，减少启动参数进入日志的风险。旧实例不会因升级自动改写。外部进程仍通过 `-k` 接收共享密码，有权查看本机进程参数的用户可能看到它。请限制本机访问，导出日志和配置前先脱敏。
- systemd 使用 `link42-udp2raw-{角色}@{实例}.service`。OpenWrt 用 procd 管理 `/etc/init.d/link42-udp2raw-{角色}-{实例}`。角色为 `server` 或 `client`。断开只停止实例，清理旧实例时还会禁用服务并移除对应记录。
- [独立菜单安装](agent-public-deployment.md)使用 `/etc/udp2raw/`，与受管实例的配置目录分开，默认共用同一程序。部署受管连接无需运行独立菜单。两种方式并存时需核对端口和程序版本，避免重复定义同一条转发。

## 安装与配置 mimic

mimic 在出口网卡上处理 WireGuard UDP 流量。Agent 的运行检测要求非 OpenWrt Linux、systemd、amd64 或 arm64，并且内核的主次版本高于 6.1。6.1 系列即使带有更高的补丁号也不满足条件。

1. 分别到两端的「节点设置 → Agent 管理 → 中间层插件」。如果已经显示「已安装」，可进入连接配置。自动安装还要求 Debian 或 Ubuntu、代号为 `bookworm`、`trixie` 或 `noble`，具备 `dpkg`、`apt-get` 并上报 `middleware.install.mimic`。
2. 在维护窗口点击「安装最新版」。Agent 从 `hack3ric/mimic` 的最新正式发布中匹配发行版和架构，校验 `mimic` 与 `mimic-dkms` 两个 deb 包的配套摘要。需要能访问发布资源和系统软件源。若节点配置了 GitHub 代理，发布元数据优先直连，失败后尝试代理，资产下载使用配置的代理。
3. 安装会处理包管理器依赖，尝试安装 DKMS、构建工具和内核头文件。若显示「需要重启」，请安排节点进入已有模块的内核。Agent 不会自动重启节点。安装任务完成后还要等待心跳确认两端都有 `middleware.mimic`。检测包括包状态、程序、服务单元、运行用户、内核模块及版本命令。
4. 选择「mimic」，为两端填入真实可达的入口 IP、WireGuard 监听端口和对应的出口网卡。选承载外层流量的网卡，避开 WireGuard 虚拟接口。启用时任一端的网卡名为空或只有空白字符都会被拒绝。入口端口可使用对外映射值，留空时使用该端监听端口。防火墙需允许对应的 WireGuard 端口。
5. 一般可使用 `xdp_mode=skb`。在「链路类型」下拉菜单中，普通以太网选择默认的 `eth`，无链路层头的接口可选 `none`。XDP 也支持 `auto` 和 `native`，使用 `native` 前应确认驱动支持。握手与保活间隔可留空或填非负整数，填充长度可留空或填 0 至 16 字节。

例如 B 的入口 IP 为 `2001:db8:2::20`，WireGuard 监听 `51821`，对外映射为 `42021`。A 侧 Peer 和 mimic 过滤器都应使用对外端口，过滤器为 `filter = remote=[2001:db8:2::20]:42021`。B 侧则使用 A 的实际入口。mimic 过滤器要求 IP 字面量，无法使用域名。

### 同一网卡承载多条连接

每条活动连接的片段保存在 `/etc/link42/middleware/mimic/{网卡}/{实例}.conf`，暂停时扩展名改为 `.paused`。Agent 把活动片段汇总到 `/etc/mimic/{网卡}.conf` 的 `# BEGIN Link42 managed mimic filters` 与 `# END Link42 managed mimic filters` 之间。请把手工过滤器放在这两行之外，以便下次合并时保留。

同一网卡共用 `mimic@{网卡}.service`。暂停或删除单条连接时，其他活动片段和手工配置仍会参与合并。仍有配置时服务可能重启，网卡上其他连接可能短时受影响。配置清空后服务才会被禁用。启动会恢复本连接的暂停片段，也兼容旧版只停服务的节点。

## 调整、断开与删除

| 操作 | 主控和 Agent 如何处理 |
| --- | --- |
| 创建或编辑 | 每个节点独立执行。udp2raw 依次安装、应用实例、应用 WireGuard。mimic 已预装，先应用过滤器再应用 WireGuard。应用动作包含启用与启动操作。 |
| 修改参数 | 角色和网卡不变时原地更新。切换插件、改变服务端、改绑网卡或关闭中间层时，安排停止和清理旧实例，再按新设置部署。关闭后记得核对直连入口与端口。 |
| 断开双方连接 | 取消尚未领取的相关部署任务，安排停止 WireGuard 和中间层。已领取的任务需要先结束。停止会保留配置。 |
| 启动双方连接 | 通常先恢复中间层，再启动 WireGuard。若某端上次 WireGuard 应用失败或被取消，主控会为需要恢复的该端重新部署。 |
| 仅删除 Link42 记录 | 要求双方在线并已停止。删除两端主控记录和监测历史，保留节点上的配置。 |
| 删除记录并清理节点 | 额外安排清理中间层实例和节点 WireGuard 配置。删除记录后仍需检查清理任务，这项操作不会卸载整套插件软件。 |

**从导入配置转换时先备份。** 在受管连接表单中，选择本端导入记录时也要选择对应的对端记录。仅可选择未受管的导入配置，多个 Peer 要先拆成点对点连接。原 Peer 指向回环地址时，先核对旧代理和实际入口。地址缺失或与节点登记信息不符时，页面会要求额外确认。替换会移除旧记录和监测历史，安排停止并删除原接口，再用新密钥部署。新连接不继承旧 DNS，双方共用表单中的 MTU、路由表与保活设置。

## 诊断与恢复

先在「任务中心」分别按两端节点筛选，记录最先失败的任务编号。管理 API 的 `GET /api/tasks/{task_id}` 可读取单个结果。后续任务如果因依赖失败而结束，先处理上游的安装、实例应用或旧配置清理错误。

- **单边已部署。** 双方的任务独立执行，某一侧失败不会自动撤销另一侧。核实两端实际配置和任务终态，修复相应依赖后再启动双方连接。需要改参数时重新保存。正在断开时，等停止结束再操作。
- **udp2raw 启动失败或握手超时。** 先检查主控资产是否存在、架构是否匹配、节点能否下载并校验。再核对两端角色、转发端口和真实入口。FakeTCP 持续出现 RST 时检查自动规则、入口防火墙区域和 NAT 转发。ICMP 尤其要检查监听 IP 是否属于本机。应用失败会尝试恢复旧角色文件、原先的运行状态和开机自启状态。若安装回退未完成，请保留错误指示的备份目录，核对原文件、服务和实际运行的实例。
- **mimic 不可用或应用失败。** 区分可安装、等待重启和已就绪。检查发行版资产、内核头文件和 DKMS 模块是否匹配当前内核。网卡规则更新失败时，Agent 会尝试恢复活动片段、暂停片段及系统配置。若结果提示回滚失败，保留现场，核对同网卡所有连接与手工过滤器后再恢复服务。
- **服务已启动但业务不通。** 检查对端可达性、双方 AllowedIPs、路由和 MTU。新建表单对 udp2raw 建议 1300，对 mimic 建议 1408，手动输入会保留。含 IPv6 隧道地址时 MTU 不得低于 1280。服务进程运行无法单独证明握手和路由正常。

## API 与维护契约

使用主控管理会话，Cookie 会话的写请求带 `X-Link42-CSRF: 1`。下面的 `{interface_id}` 决定本端视角，换用另一端的接口 ID 后，服务端所在端或两端的网卡字段也会相应翻转。

| 方法 | 路径 | 作用 |
| --- | --- | --- |
| POST | `/api/nodes/{node_id}/middleware/mimic/install` | 节点级安装。已安装时可直接返回 `succeeded` 和空 `task_id`。udp2raw 由连接部署流程安装。 |
| POST | `/api/nodes/{node_id}/wireguard/managed-links` | 创建并返回双方接口 |
| GET、PATCH | `/api/wireguard/configs/{interface_id}/managed-link` | 读取或更新双方配置 |
| POST | 上述单条连接路径后接 `/start` 或 `/stop` | 启动或断开双方连接 |
| DELETE | 上述单条连接路径 | 默认保留节点配置，显式传 `?delete_node_config=true` 才安排清理 |

要复现前面的 udp2raw 示例，向 `POST /api/nodes/{node_id}/wireguard/managed-links` 提交以下 JSON。路径中的 `node_id` 使用 A 的编号，`peer_node_id` 改用 B 在当前主控的编号，并替换示例地址。此请求会创建连接和部署任务，适合在隔离环境核对字段。

```json
{
  "peer_node_id": 8,
  "local_interface_name": "wg_a",
  "peer_interface_name": "wg_b",
  "local_tunnel_ips": ["192.0.2.1/32", "2001:db8:42::1/128"],
  "peer_tunnel_ips": ["192.0.2.2/32", "2001:db8:42::2/128"],
  "peer_listen_port": 51821,
  "peer_endpoint_host": "2001:db8:2::20",
  "mtu": 1300,
  "table_name": "off",
  "udp2raw": {
    "enabled": true,
    "server_side": "peer",
    "server_connect_host": "2001:db8:2::20",
    "server_listen_host": "::",
    "server_listen_port": 41001,
    "server_forward_host": "127.0.0.1",
    "client_listen_host": "127.0.0.1",
    "client_listen_port": 23001,
    "raw_mode": "icmp"
  }
}
```

示例使用 IPv6 外层，`server_forward_port` 留空，由主控取 B 的监听端口。两端未指定的 AllowedIPs 默认使用对方隧道地址，`table_name="off"` 表示路由需另行维护。API 还兼容省略 `server_connect_host` 后使用服务端真实入口 IP 的旧请求。Web 表单要求显式填写连接 IP。

**更新时提交完整双端设置。** `PATCH` 要求双方接口名和隧道地址。缺省字段可能恢复默认值，省略两个插件对象会关闭中间层。读取结果中的 `middleware` 用于展示，写入时按类型使用 `udp2raw` 或 `mimic` 字段，设 `enabled=true`，不得同时启用。

### 维护现有连接和扩展动作

- [双端路由](../apps/api/link42_api/routes/managed_links.py)和[入口转换](../apps/api/link42_api/wireguard_middleware.py)分别保存真实入口 `extras.managed_endpoint`、插件设置 `extras.middleware` 和实际 Peer Endpoint。新连接两端共享 `extras.middleware_instance`，历史记录缺少实例名时沿用 `link42-{较小接口ID}-{较大接口ID}`。旧记录可能两端保存同一方向，读写时需按当前接口还原角色，不能将客户端回环地址当成公开入口。
- [中间层编排](../apps/api/link42_api/middleware_deployment.py)通过 `depends_on_task_id` 串起同一节点上的任务。普通部署须等待前序成功。带清理标记的停止和中间层删除可在前序失败后继续。演练模式下，写操作以 `dry_run` 失败上报，依赖它的部署不会因此放行。
- 安装任务统一使用 `middleware.install`。实例任务使用 `middleware.{插件}.{动作}`，支持 `apply`、`start`、`stop`、`delete` 和 `status`。新增类型需要同步[任务要求](../packages/link42_common/connection_types.py)、[演练模式限制](../packages/link42_common/agent_protocol.py)、[Agent 处理器](../apps/agent/link42_agent/task_handlers.py)和[节点实现](../apps/agent/link42_agent/middleware.py)。
- 维护时同时核对[表单](../apps/web/src/WireGuardFields.tsx)、[请求模型](../apps/api/link42_api/schemas/wireguard.py)和节点端约束。回归场景包括[反向编辑、切换及中断恢复](../tests/test_managed_link_lifecycle.py)、[共享网卡和服务失败](../tests/test_middleware_instances.py)、[参数解析](../tests/test_udp2raw_wrapper.py)及[浏览器中的协议提示和口令保留](../tests/browser_plugins.py)。
