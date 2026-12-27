# 决策记录

1. 在独立 Git 分支重建。保留 240c450 以及未经追踪的本地库和构建资产。原有可验证的解析器、适配器、测试与迁移兼容行为继续作为领域资产复用。
2. 选择 FastAPI、SQLAlchemy、Pydantic、SQLite 与 React/TypeScript。自管网络规模与现有接口适合单体，变更编程语言、加入消息中间件或要求独立数据库的代价高于收益。
3. 主控、Web 和 Agent 目标版本 0.7.0，线协议仍是 1。保留管理员、节点、第三方三类身份。没有多租户和地址池的有效需求。
4. 新增只读任务中心。运维人员要查清双端何时领取和执行，不应为此获取密钥、配置正文、命令原始输出或触发重复部署。
5. 在 SQLite 显式事务内记录有序结构版本，首次识别历史库后再迁移。自动升级备份之外仍要求保留可配合旧版本恢复的原始离线快照。参考 [SQLAlchemy 的 SQLite 事务说明](https://docs.sqlalchemy.org/en/20/dialects/sqlite.html#transactions-with-sqlite-and-the-sqlite3-driver)、[SQLite 在线备份](https://sqlite.org/backup.html) 和 [外键检查](https://sqlite.org/pragma.html#pragma_foreign_key_check)。
6. 浏览器通过临时回环地址访问真实主控与打包 Web。设备交互只以测试替身验证。依照工作区约束，不在宿主机运行被测安装器、独立脚本、CLI、Agent 或打包程序。
7. 监测摘要改用每个目标的时间与主键索引，优先在数据库内取有界记录，然后按正序逐目标处理。两个端点可共用同一批查询，统计口径与详情保持一致。对比窗口排名、按索引全量读取和关联子查询后选定最后一种，限定验证平台为 SQLite。
8. 默认构建路径按 [Docker 多阶段构建](https://docs.docker.com/build/building/multi-stage/) 分离 Web、主控 wheel、Agent 工具和发布资源校验。运行用户 10001，初始化布局依赖 [空卷预填充规则](https://docs.docker.com/engine/storage/volumes/)，已有卷升级必须先备份并校验所有权。
9. Node 24 与浏览器回归使用固定 SHA 的 [checkout](https://github.com/actions/checkout/releases/tag/v7.0.1)、[setup-node](https://github.com/actions/setup-node/releases/tag/v7.2.0)、[setup-python](https://github.com/actions/setup-python/releases/tag/v7.1.0)。浏览器运行环境参考 [Playwright CI 说明](https://playwright.dev/python/docs/ci)。
10. 发布资源以规范 USTAR 归档摘要绑定构建源码和缓存，按平台、工具和内容决定复用。验证入口 VERIFY_ONLY=1 不推送。安装脚本令牌默认由节点终端交互读取，支持受限权限文件和旧环境变量。
11. 将 PATCH 的“可省略”和“允许 null”分开建模。通过 [Pydantic 的 SkipJsonSchema](https://pydantic.dev/docs/validation/latest/concepts/json_schema/#skipjsonschema-annotation) 排除仅用于识别缺省的 None 分支，实时验证器仍拒绝显式 null。
12. 高频轮询先只读校验令牌，再以已确认的令牌摘要为条件更新心跳并锁定节点。仅非空队列预读索引，持锁复查任务身份、状态和能力。旧版 SQLite 使用写入后重查方案。超时检查在写锁内使用同一时间点，避免过期任务在等待期间越过截止时间。
13. 控制器只需要生成 WireGuard 密钥。使用已依赖的 [cryptography X25519](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/x25519/) 实现和系统随机源，私钥序列化与 [wg genkey](https://git.zx2c4.com/wireguard-tools/tree/src/genkey.c) 的[格式](https://git.zx2c4.com/wireguard-tools/tree/src/curve25519.h)一致。用 [RFC 7748 第 6.1 节](https://www.rfc-editor.org/rfc/rfc7748.html#section-6.1) 的公开向量及临时双节点 HTTP 请求验证。减少每次建链的五个外部进程及镜像依赖，执行节点仍使用系统工具。
14. 端口占用报告仅解析节点已有的本机监听信息，不对外发包探测。数据源缺失或超限时，控制台保留可用记录，同时明确提示结果不完整。OpenWrt 与 wg-quick 复用配置解析逻辑。
15. [udp2raw 参数与日志](https://github.com/wangyu-/udp2raw/blob/master/misc.cpp)与[日志级别](https://github.com/wangyu-/udp2raw/blob/master/log.h)决定了密码的字节上限和新服务参数。实例文件整份写前检查，避免一条更新阻断同一文件中其他实例的读取。进程参数对有权限的本机用户仍可见。
16. [OpenWrt ifup](https://raw.githubusercontent.com/openwrt/openwrt/main/package/network/config/netifd/files/sbin/ifup) 会触发网络重载。应用改动前读取受影响接口的 [ifstatus](https://raw.githubusercontent.com/openwrt/openwrt/main/package/network/config/netifd/files/sbin/ifstatus) 和 [netifd 状态](https://github.com/openwrt/netifd/blob/master/ubus.c)，拒绝未知或正在建立的状态。失败后先还原磁盘并排除残留的 UCI 更改，再重载、按依赖顺序恢复原运行状态并限时核对。大批命令仅限制报告明细，保留执行总数、截断标记与清理结果。

## 控制面并发和授权
- 按 [ASGI root_path](https://fastapi.tiangolo.com/advanced/behind-a-proxy/) 与应用实际匹配路径做鉴权、请求体大小限制、错误格式和指标分类，包含多级挂载。反代仍须显式受信，登录和改密先计算再加锁复检。短会话的续期窗口不超过空闲超时的三分之一。
- [SQLite 写事务](https://sqlite.org/lang_transaction.html)限制同一时刻的写入方，跨请求不能只依赖读缓存或可能复用的数字编号。改变权限、部署和凭据时按节点身份与配置实例复核，生成响应时仍持有写事务。历史数据库补列后在应用端显式写入时间，使用真实索引及条件核对结构状态。
- 同步清理按节点保留至实际回执。原有删除接口在同一事务移除控制记录、写入 Agent 队列和未完成的清理引用，避免改变旧版删除后列表和监测行为。失败后保留设备名。管理员核对名称与版本后可重试未完成的停止和删除步骤，不能执行任意旧任务。放弃会释放名称，节点已有文件及已执行动作不回滚。对缺少明确确认和实例身份的历史记录不补发清理。
- 旧 systemd 升级器不能核实当前实例，所有 0.7.0 前的 systemd 节点改为手动覆盖。旧清单允许缺省协议，明确不兼容的资产在下载和派发前拒绝。
- 依据 [UCI 命令行](https://raw.githubusercontent.com/openwrt/uci/master/cli.c)和[增量处理](https://raw.githubusercontent.com/openwrt/uci/master/delta.c)，隔离临时增量并复查原配置。外部程序仍可能在最终核对和提交之间写入，维护窗口应避免并行修改。

## 控制台视觉与动效

- 导航和节点目录分别承担工作区切换与节点选择。桌面端允许收起目录，手机保留独立节点页，空库先显示接入第一台主机的操作。
- 概览区分当前方向和历史时间两个维度。圆环按全部节点或全部受管链路计算，小图比较各探测方向当前的读数，方向过多时分组取峰值，丢包为零时只画基线。具体样本和时间窗保留在监测详情。
- 拓扑标签、断点与流光使用同一条曲线。颜色、文字、线型和读屏说明共同表达状态。流光仅用于正常和波动状态。登录页的地球与画布底纹使用随包提供的陆地坐标，装饰连线和示意位置不使用生产地址。
- 动效开关在本机记忆，系统减少动态效果优先。暂停后仍可缩放、拖动、聚焦、切换主题和接收最新数据。后台标签页暂停动画，离开可视区的地球停止逐帧绘制，拓扑停止持续动效。

## 密集拓扑

- 全网、直连、分组、矩阵与异常使用同一份读模型。用无向邻接计算对端数，按真实隧道统计链路和异常数。保留每条隧道的原始方向、监测和接口编号，部分故障不会被可用备线掩盖。
- 布局只依赖节点与邻接结构、容器方向和已保存坐标。按真实卡片尺寸规划路径和标签。多中心图超过 72 个节点或 180 对直连时，沿网格分配位置并优先在行列间隙绕行。手动位置可限制可用路径，绕行搜索设上限，完整读数仍可从直连、矩阵和详情查询。
- 主控没有运营商和自定义标签字段。按账号在浏览器保存两个可选字段，分别参与分组，避免从 IP 或名称推断运营商。地域仍由节点设置维护，分组不会写入拓扑坐标。
- 小图保留拖动和详情入口。锁定、逐跳查看、分组和定位只改变浏览器视图。全屏和概览共用锁定对象，监测刷新按编号查找最新读数。关闭动效或开启系统减少动态效果时保留静态线型、位置与状态。

## 2026-12-27 节点地域

- 节点表单只提供一个可搜索的地域选择器，已使用的地点优先，允许保留或输入自定义地域。主控继续保存原有的 `region`，目录和拓扑共用浏览器内的别名表。没有新字段、后台回填或外部定位请求。
- 识别出至少两个不同的地域组时默认按地域查看，否则沿用连接分组。点击组卡片仅查看成员，显式切换分组方式才改变当前偏好。保留原始地域视图和 Looking Glass 的精确筛选。
- 地域布局仅用于分组示意图。最多为 6 组比较几种布局与有限个排列，惩罚穿过卡片、连线交叉和偏离地域方位。拥挤时复用列表，独立保留全网节点和手动位置。
