# Agent 版本与升级

适用主控和 Agent 0.7.0。常规配置、轮询、演练及结果确认见 [节点运行与故障处理](agent-runtime.md)。发布资产构建见 [Agent 构建](agent-binary-build.md)。

## 版本和能力协商

`packages/link42_common/version.py` 分别定义主控版本、Agent 版本和协议版本。本次协议仍为 1。推荐先升级主控，再分批升级节点。单个节点升级完成后先检查版本、服务状态和现有连接，再处理下一批。

Agent 在注册、心跳和轮询中携带 `agent_version`、`protocol_version`、`capabilities` 和 `platform`。平台信息包括系统、架构、服务后端、C 库和内核信息。显式空列表或空对象表示清空已有快照。不要为兼容旧节点而在主控伪造能力。

主控从 `packages/link42_common/connection_types.py` 的 `TASK_REQUIREMENTS` 读取每类任务要求的最低版本及能力。Agent 的实际能力由节点后端和可用工具决定。新增能力需要同步更新共享要求、节点处理器、主控任务创建及领取校验、协议测试。

## 选择升级方式

| 环境 | 当前支持的方式 |
| --- | --- |
| 具备 `agent.self_upgrade` 和 `systemd-run` 的 glibc Linux 节点 | 使用与平台匹配的二进制。0.7.0 从本机读取 `LINK42_AGENT_BIN`，默认 `/usr/local/bin/link42-agent`。目标必须是非符号链接的普通文件，打包模式还会核对当前运行的程序。旧版本使用自定义目录时先通过安装器升级。 |
| 具备 `agent.self_upgrade` 的 OpenWrt UCI/procd 节点 | 使用 `openwrt-source` 源码包，替换安装目录内的 `src`。 |
| 其他 musl Linux 节点，包括 Alpine x86_64 和 arm64 | 安装器可以使用 `openwrt-source` 源码包执行[手动覆盖安装](agent-public-deployment.md#覆盖升级与回退)，需要 Python 3.9 及以上环境。 |
| OpenRC、缺少 `systemd-run` 的 systemd 节点、未上报自升级能力的老版本 | 使用安装器执行人工覆盖升级。先核对已有节点配置、目标平台和资产。直接调用 wg-quick 的环境需先配置受支持的服务后端。 |
| 缺少匹配资产、清单字段错误或主控地址不可达 | 先修复发布目录、主控设置或反向代理，避免反复下发同一任务。 |

在主控的系统设置中填写节点实际访问的地址。升级下载地址必须与节点配置的 `LINK42_SERVER_URL` 同协议、同主机、同端口，且直接返回资源。主控可以继续兼容已有 HTTP 部署。正式环境建议使用 HTTPS 并确认节点信任其证书，尤其是会传递节点令牌和升级资产的请求。

## 管理接口与发布清单

| 接口 | 用途 |
| --- | --- |
| `GET /api/agent/releases` | 查看清单中的版本及平台资产。 |
| `GET /api/nodes/{node_id}/agent/upgrade-plan` | 查看当前版本、候选版本、平台匹配结果、可用升级方式及原因。可指定 `target_version` 和 `force`。 |
| `POST /api/nodes/{node_id}/agent/upgrade` | 请求单节点升级。可选字段为 `target_version` 和 `force`。重启未确认时返回 409。 |
| `GET /api/agent/releases/{version}/download?platform={platform}` | 按版本和平台下载清单中的资产。 |

升级计划中的 `upgrade_mode` 可能是 `self_upgrade`、`manual`、`none` 或 `unavailable`。仅 `self_upgrade` 可以入队。下载资产的 `install_mode` 取 `binary` 或 `source`，在节点任务中以 `upgrade_mode` 传递。

主控默认从 `/opt/link42/releases/agent/manifest.json` 加载发布清单。每个版本的 `assets` 按平台名索引，包含相对文件路径、64 位十六进制 SHA-256、可选字节数和安装方式。发布时须将清单与它引用的文件一起更新。避免把本机新 glibc 构建出的二进制标注为适用于旧系统的产物。

同一系统和架构有多个 glibc 版本时，主控按主次版本号选择节点可运行的最高基线。例如 glibc 2.28 只能使用基线为 2.28 或更早的程序。构建流程可能给同一份程序同时标记 `linux-x64` 和 `linux-x64-glibc2.31`，因此有明确基线时不会回退到通用别名。旧清单若只有通用别名，发布方需自行确保兼容性。手动覆盖命令只在公共安装入口可取得匹配资产时提供。

## 任务与回执

1. 主控为 `agent.self_upgrade` 任务生成 32 位十六进制 `upgrade_id`，记录当前版本、平台、目标版本、指定资产和 `force`。领取时重新检查节点和清单。若节点版本或平台变化、指定资产不再匹配或主控地址变化，任务将失败，需要重新查看升级计划。强制重装或降级也只对创建时的节点版本有效。主控等待已领取的普通任务完成，单独派发升级任务。旧主控若混发普通任务和升级，0.7.0 节点先执行普通任务。有未确认结果或同批存在多项升级时，拒绝本次升级并返回 `upgrade_busy`。
2. 节点下载到同目录临时文件，检查大小和摘要。下载上限为 512 MiB。二进制只接受固定的 `--version` 检查，输出必须与目标版本完全一致。源码包按流读取，最多 10,000 项，文件总量最多 64 MiB，并限制额外归档头、路径、重复条目和特殊文件。节点静态检查入口文件和版本常量。
3. 完成准备后，节点写入 `staged`，调度后台升级，并回报任务结果。任务执行成功仅代表已完成调度。主控仍会等候新进程确认，暂缓向该节点下发普通任务。
4. 后台脚本写入 `restarting`，停止服务，保留原版本并替换安装内容。启动后等待 5 秒并检查服务状态。此检查只能确认服务管理器中的状态，连接健康还需另行核对。
5. 升级脚本原子写入最终状态。随后 Agent 在注册、心跳或轮询时发送 `platform.agent_upgrade`，只包含 `upgrade_id`、`target_version`、`status` 以及失败时的简短说明。主控按最新任务及目标版本核对回执。已经确认的终态不会被旧回执覆盖。

| 回执 | 主控处理 |
| --- | --- |
| `staged`、`restarting` | 等待终态，即使已收到目标版本号也可能仍在进行本地健康检查。 |
| `healthy` | 运行版本与目标版本一致时确认为 `ok`。 |
| `rolled_back` | 本次升级已回退。检查原版本的服务、日志和配置。 |
| `failed` | 下载、验证、调度或回退失败。服务无法启动时需要节点侧介入。 |

旧节点不带升级回执时，主控可以通过实际版本切换到目标版本确认升级。相同版本的重装无法仅凭版本号判断成功。已结束的升级任务超过 10 分钟仍无重启确认时，主控在后续检查中标记失败并释放等待。若任务仍处于运行中，则按任务本身的超时规则处理。无回执时不要推断实际安装状态。

## 节点本地恢复

- systemd 默认在 `/var/lib/link42/agent` 保存下载文件、备份和 `upgrade-state.json`。升级脚本必须通过 `systemd-run` 创建独立的 systemd 临时单元，避免停止旧服务时连带终止升级进程。旧 Agent 可能未报告这一工具是否可用，升级前先在节点确认。
- 检测到 OpenWrt 系统标识时，升级工作目录默认为安装目录下的 `.link42-agent-upgrade`。源码的暂存和备份目录分别为 `.link42-agent-src.new` 和 `.link42-agent-src.bak`，与 `src` 同级。自定义源码目录需要保留安装器的模块布局。
- OpenWrt 替换时收到可捕获的中断信号会按实际目录状态尝试回退。断电、强制终止和文件系统故障可能阻止自动恢复。若 `src` 缺失，请先保留暂存、备份和状态文件，检查原版本备份是否完整，确认服务已停止后再恢复原目录。
- 可用 `LINK42_AGENT_UPGRADE_DIR` 指向独立的绝对非根目录。不能与源码、暂存或备份目录重叠。不要在升级运行期间删除这些文件。
- 如升级失败，先核对本地服务状态、实际版本和回执，再决定是否使用已知可用版本覆盖安装。保留原有节点身份与配置。不要因一次升级错误删除 WireGuard 或 GRE 配置。

实现入口为 `apps/agent/link42_agent/upgrade.py`、`apps/api/link42_api/routes/upgrades.py`、`apps/api/link42_api/agent_releases.py` 和 `apps/api/link42_api/upgrade_progress.py`。自动化单测使用隔离文件和服务替身，实际进程替换及重启回退需要在目标平台的隔离环境验证。
