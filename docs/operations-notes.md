# Link42 0.7.0 主控运维手册

主控在同一端口提供 Web、API、安装脚本和下载。每套数据只运行一个主控进程，SQLite 放在本机持久存储上。节点主动连接主控，主控无需直接登录节点。主控使用 `cryptography` 的 X25519 生成 WireGuard 密钥，无需安装 `wireguard-tools`。实际配置隧道的节点仍需对应的 WireGuard 工具。

- 新装可选 [Docker Compose](#docker-compose-新装) 或 [systemd](#systemd-新装)，随后完成[首次登录](#首次登录)与[代理配置](#https-与受信代理)。
- **已有实例请从[停写与备份](#停写与备份)开始。** 先核对正在使用的库、配置和主密钥。升级时看到全新面板或新初始密码，立即停止新实例，排查挂载和路径。
- 已有可靠恢复点可直接查看 [Docker 卷恢复](#docker-卷迁移与恢复)、[systemd 旧库迁移](#systemd-旧库迁移与恢复)、[切换验收与回退](#切换验收与回退)或[巡检与故障排查](#巡检与故障排查)。
- 部署命令以 Linux、Bash 和仓库根目录为例。生产切换需安排维护窗口。演练仅用获准的隔离环境和测试数据，切断通往真实节点、用户和外部集成的路径。

## 运行目录

| 项目 | Compose 容器内 | systemd 模板 |
| --- | --- | --- |
| 运行身份 | `10001:10001` | 系统用户和组 `link42:link42`，由主机分配编号 |
| 数据库 | `/link42/data/link42.db` | `/var/lib/link42-controller/data/link42.db` |
| 配置、品牌文件、默认主密钥 | `/link42/config/` | `/var/lib/link42-controller/config/` |
| Web | `/opt/link42/web` | `/opt/link42/apps/web/dist` |
| Agent 版本和资源 | `/opt/link42/releases/agent` | `/opt/link42/dist/controller-agent-releases` |
| 安装资源根目录 | `/opt/link42` | `/opt/link42` |
| 主机默认入口 | `127.0.0.1:8000` 映射到容器的 `8000/tcp` | `127.0.0.1:8000` |

容器内监听 `0.0.0.0:8000`，对外边界由主机端口映射、防火墙和容器网络共同决定。仅让受信服务接入主控网络。旧版 Docker Engine 在 28.0.0 之前有同一二层网络可达回环发布端口的例外，参阅 [Docker 端口发布](https://docs.docker.com/engine/network/port-publishing/)。使用受维护的运行环境，并从外部复核 `8000` 无法直连。

## Docker Compose 新装

使用支持 BuildKit 的 Docker Engine 和 Compose 插件，构建机需能执行 `linux/amd64` 阶段。干净检出可直接构建 Web、API、Agent 和公开资源。先用 `docker compose ls --all` 和 `docker volume ls` 确认没有同名项目或历史运行卷，再执行下列命令。

```bash
docker compose -f deploy/docker-compose.yml config --quiet
docker compose -f deploy/docker-compose.yml up -d --build
docker compose -f deploy/docker-compose.yml ps
curl -qfsS --noproxy '*' --max-time 5 --retry 15 --retry-connrefused --retry-delay 2 \
  http://127.0.0.1:8000/api/ready
```

首次构建需要下载依赖，启动完成后就绪接口应返回 `{"status":"ready"}`。若还在启动，先查看[日志和探针](#巡检与故障排查)。默认镜像为 `link42/controller:local`，`pull_policy: never`。使用已核验并加载的镜像时设置 `LINK42_IMAGE`，将启动命令改为 `up -d --no-build`。参阅[镜像构建和离线部署](release-build-and-push.md)。

[Compose 文件](../deploy/docker-compose.yml)将命名卷 `link42-runtime` 挂在 `/link42`。Docker 会把镜像预建目录填入新空卷。[已有卷和绑定挂载](https://docs.docker.com/engine/storage/volumes/)需要另行检查属主和模式。项目名影响实际卷名，本例未指定项目名时通常是 `deploy_link42-runtime`。使用 `-p`、`--env-file` 或多个 `-f` 时，后续每条管理命令都应保留同样的选项，参阅 [Compose 项目名优先级](https://docs.docker.com/compose/how-tos/project-name/)。

## systemd 新装

在目标 Linux 系统准备 Python 3.12（项目最低 3.11）、venv、curl 和 systemd。以下示例在专用的 `/opt/link42` 干净检出构建，另需 Node.js 24、npm 和 [Agent 构建环境](agent-binary-build.md)。也可把已校验的 Web 和 Agent 资源从构建机带入。运行用户无需 Docker 权限。

由受信部署用户在最终安装路径执行，虚拟环境的启动入口会记录绝对路径。程序、依赖和发布资源由部署用户管理，确保 `link42` 只能读取和执行。安装资源路径各级使用实际目录，保留 `deploy/sh/`、`udp2raw_sh/udp2raw.sh` 和 `udp2raw_sh/udp2raw_bin/`。

```bash
cd /opt/link42
python3.12 -m venv .venv
.venv/bin/python -m pip install --only-binary=:all: --require-hashes -r deploy/controller.lock
.venv/bin/python -m pip install --no-deps .
.venv/bin/python -m pip check
npm --prefix apps/web ci
npm --prefix apps/web run build
scripts/agent/prepare-release-assets.sh
.venv/bin/python scripts/agent/verify-release-assets.py dist/controller-agent-releases --current
```

仅在首次安装、下列账户和目标文件尚不存在时创建。已有系统账户先核对其身份与组，已有环境文件和 unit 应保留原件并逐项合并。旧实例必须先按[迁移说明](#systemd-旧库迁移与恢复)放好数据，才能启动服务。

```bash
set -e
for path in /etc/link42/controller.env /etc/systemd/system/link42-api.service /var/lib/link42-controller; do
  sudo test ! -e "$path"
  sudo test ! -L "$path"
done
sudo useradd --system --user-group --no-create-home --home-dir /var/lib/link42-controller \
  --shell /usr/sbin/nologin link42
sudo mkdir -p /etc/link42
sudo install -m 0600 deploy/controller.env.example /etc/link42/controller.env
sudo install -m 0644 deploy/systemd/link42-api.service /etc/systemd/system/link42-api.service
sudo systemctl daemon-reload
sudo systemctl enable --now link42-api.service
sudo systemctl is-active link42-api.service
curl -qfsS --noproxy '*' --max-time 5 --retry 15 --retry-connrefused --retry-delay 2 \
  http://127.0.0.1:8000/api/ready
```

[服务模板](../deploy/systemd/link42-api.service)使用 `ProtectSystem=strict` 和 `StateDirectory=link42-controller`。systemd 会创建权限为 `0700` 的状态目录，原目录属主不符时可能递归改属主。请将该目录专用于主控，避开 Agent 的 `/var/lib/link42/agent` 和 BIRD 备份，详见 [systemd 目录管理](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#RuntimeDirectory=)。自定义写入目录需同时具备文件系统权限和 unit 允许的写入范围。

## 首次登录

在本机打开 `http://127.0.0.1:8000/`，远程管理可先用 SSH 本地转发，也可使用已配置好的同源 HTTPS。**只在私密、未录屏且不采集输出的交互终端**选择以下一条命令。不要把输出复制到工单、聊天、命令行参数或 CI 日志。

```bash
# Compose
docker compose -f deploy/docker-compose.yml exec controller cat /link42/config/initial-admin-password
# systemd
sudo cat /var/lib/link42-controller/config/initial-admin-password
```

1. 新库默认用户名为 `pmman`，密码随机生成，文件权限为 `0600`。已设置管理员密码的库重启后沿用原账号，环境变量 `LINK42_ADMIN_USERNAME` 和 `LINK42_ADMIN_PASSWORD` 无法重置密码。
2. 登录后打开「系统设置 → 站点与账号」，填写节点能访问的「主控访问地址」，例如 `https://panel.example.com:8443` 或 `https://[2001:db8::42]:8443`。地址不带路径前缀、用户信息、查询参数或片段。不要把浏览器使用的回环入口当作远端节点地址。
3. 设置独立强密码并保存，确认初始密码文件已移除，使用新密码重新登录。主控只保留一份有效管理会话，重新登录会替换原会话。备份此实例的主密钥，再按[节点安装说明](agent-public-deployment.md)接入节点。

## 配置与主密钥

[环境模板](../deploy/controller.env.example)不含凭据。将需要的配置保存在仓库外的受限文件中。systemd 可读 `/etc/link42/controller.env`，修改后重启服务。Compose 可使用 `docker compose --env-file /etc/link42/controller.env -f deploy/docker-compose.yml …`，用 `up -d --no-build` 重新创建变更的服务。[Shell 环境优先于环境文件](https://docs.docker.com/compose/how-tos/environment-variables/variable-interpolation/)，`--env-file` 只为 Compose 提供变量替换，容器中只会收到镜像或服务定义明确设置的项。应用还会读取工作目录的 `.env`，升级前排查遗留配置。

| 变量 | 默认值与用途 |
| --- | --- |
| `LINK42_BIND_ADDRESS`、`LINK42_PORT` | Compose 主机端默认 `127.0.0.1`、`8000`。systemd 在 `ExecStart` 固定监听地址和端口。 |
| `LINK42_IMAGE`、`LINK42_AGENT_ASSETS` | Compose 镜像和构建阶段。默认 `link42/controller:local`、`agent-build`，预制资源使用 `agent-prepared`。 |
| `LINK42_LOG_LEVEL` | 应用日志默认 `INFO`，支持 `DEBUG`、`INFO`、`WARNING`、`WARN`、`ERROR`、`CRITICAL`。 |
| `LINK42_WEB_COOKIE_SECURE` | 默认 `auto`，按请求协议决定。仅提供 HTTPS 的生产站点可设为 `true`。 |
| `LINK42_TRUSTED_PROXY_CIDRS`、`FORWARDED_ALLOW_IPS` | 默认均为空，分别控制应用和 Uvicorn 对转发头的信任。多个网络用逗号分隔。 |
| `LINK42_DATABASE_URL`、`LINK42_CONFIG_DIR` | 见[运行目录](#运行目录)。SQLite 绝对路径使用四个斜杠，如 `sqlite:////link42/data/link42.db`。 |
| `LINK42_WEB_DIST_DIR`、`LINK42_AGENT_RELEASE_DIR`、`LINK42_INSTALL_ASSET_DIR` | 分别指向 Web、含 `manifest.json` 的发布目录和包含安装脚本的根目录。未配置 Web 路径时只提供 API 和资源路由。指定后，入口 HTML 或其直接引用的静态资源缺失会中止启动。 |
| `LINK42_AGENT_OFFLINE_AFTER_SECONDS`、`LINK42_SQLITE_BUSY_TIMEOUT_MS` | 离线窗口默认 60 秒，锁等待默认 5000 毫秒，两者均为正整数。 |
| `LINK42_LOGIN_CONCURRENCY` | 并行验证登录的上限，默认 8，必须为正整数。 |
| `LINK42_WEB_SESSION_IDLE_SECONDS`、`LINK42_WEB_SESSION_ABSOLUTE_SECONDS` | 空闲和绝对期限默认 28800 秒、604800 秒，分别至少 60 秒。 |
| `LINK42_CORS_ALLOWED_ORIGINS` | 默认空，同源部署无需设置。跨源时逐个列出完整 HTTP(S) 来源，用逗号分隔，不能用通配符。 |

主密钥按非空 `LINK42_MASTER_KEY`、`LINK42_MASTER_KEY_FILE` 指定文件、配置目录 `master.key` 的顺序选择。新库默认生成 32 字节随机密钥并按 URL-safe Base64 保存。使用普通文件、无符号链接的绝对路径和 `0400` 或 `0600` 权限，确保运行用户可读。优先使用密钥文件，避免在镜像、参数、环境模板或日志中暴露值。

升级或恢复必须使用**原先实际生效的同一把密钥**。旧实例使用外部密钥时，卷中的同名文件可能缺失或属于另一把密钥。通过受信密钥管理渠道将原密钥交给新服务，在 Compose 覆盖文件中显式设置 `services.controller.environment.LINK42_MASTER_KEY_FILE` 并将文件只读挂载到对应容器路径，或在 systemd 环境文件中指定实际路径。切换前在隔离副本核实。缺失或不匹配时先找回密钥，严禁删除存储标记、用新密钥替换或清空数据库。

## HTTPS 与受信代理

以下示例适用于**同机 Nginx 直接终止 TLS**。将此段放在只接受预期域名、证书链有效的 HTTPS `server` 内。保留根路径和查询参数，原样转发 `/api/`、`/sh/`、`/res/`、`/branding/`、`/third-party-api/` 与静态文件。不要让缓存、跳转、浏览器挑战页或 SPA 回退接管下载和节点请求。

```nginx
location / {
    client_max_body_size 4m;
    proxy_pass http://127.0.0.1:8000;
    proxy_http_version 1.1;
    proxy_set_header Host $http_host;
    proxy_set_header Connection "";
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header Forwarded "";
    proxy_set_header X-Real-IP "";
    proxy_set_header CF-Connecting-IP "";
    proxy_cache off;
    proxy_next_upstream off;
    proxy_read_timeout 90s;
}
```

- 入口覆盖客户端可伪造的来源与协议头。保留 `Authorization`、`Cookie` 和 `X-Link42-*`，禁止记录这些值、请求体或含私密参数的 URL。参阅 [Nginx 反向代理指令](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_set_header)。
- 建议只让应用解析代理链，保留显式的 `FORWARDED_ALLOW_IPS=`，避免 [Uvicorn](https://uvicorn.dev/settings/#http) 提前重写来源。systemd 按示例直连时设 `LINK42_TRUSTED_PROXY_CIDRS=127.0.0.1/32`。容器看到的来源可能是网桥网关，须按实际连接核实，只有该地址代表受信代理时才加入。使用精确的 `/32` 或 `/128`，不要信任整个容器网段或所有来源。
- 若前面还有负载均衡或 CDN，先在入口根据已验证的上游还原真实来源和协议。确认只有受信代理可以到达后端。多级转发时应用从右向左检查来源链，遇到第一个非受信来源即停止。
- 先运行 `nginx -t`，通过后按维护流程加载配置。经正式 HTTPS 域名访问 `/api/ready`，检查 `Strict-Transport-Security`，并只在浏览器中核对登录 Cookie 的 `Secure`、`HttpOnly` 与 `SameSite=Strict` 属性。最后验证[所有下载入口](release-build-and-push.md#离线导出与部署后检查)。切换域名时还要核对已装节点的 `LINK42_SERVER_URL`。

## 停写与备份

### 迁移前核对

| 来源 | 0.6.34 默认布局 | 0.7.0 切换要点 |
| --- | --- | --- |
| 原 Compose | 服务 `controller`，卷内 `/link42/data/link42.db`、`/link42/config`，原镜像以 root 运行 | 保留项目名，先只读归档旧卷，在新卷中用 `10001:10001` 恢复，容器内路径不变。 |
| 旧版 `docker run` 示例 | 主机 `/opt/link42` 绑定到 `/link42`，主机数据库是 `/opt/link42/data/link42.db` | 保留整个原绑定目录。停机后按系统目录方式归档 `data`、`config`，可恢复到新命名卷。 |
| 原 systemd 模板 | `/opt/link42/link42.db`，未另设配置时使用 `/link42/config`，默认由 root 运行 | 将数据库、附属文件和原配置一起复制到独立状态目录，由系统用户 `link42` 管理。 |

上表按提交 `240c450` 的默认部署整理。旧模板可能直接对外发布 `8000`。新版默认只发布回环端口，提前规划原有域名、证书、防火墙和节点连接。先在隔离环境演练升级与回退，再按下列顺序切换。

1. 逐项核实原启动参数、挂载、环境文件、服务覆盖项、数据库及有效密钥来源。保留原软件、镜像、部署配置和代理配置的受限副本。不要向终端输出完整环境、未过滤的 `docker inspect` 或展开的 Compose 配置。
2. 暂停新变更和第三方写请求，等待运行任务回报，记录仍未完成的任务、节点数、连接及监测历史。维护开始时关闭外部流量，停掉所有访问该库的进程，再取最终快照。仅关闭浏览器无法阻止节点写入。
3. 预留原数据、副本、升级快照、迁移事务和 [SQLite WAL](https://www.sqlite.org/wal.html) 的空间。保留同一时点的数据库及存在的 `-wal`、`-shm`、`-journal`，禁止在线单拷主文件或手工删除 WAL。上线前核对目标 Python 实际使用的 SQLite 已含 [WAL 并发重置修复](https://www.sqlite.org/wal.html#the_wal_reset_bug)，发行版可能回移补丁。
4. 默认布局的归档包含主密钥和数据库，按最高敏感级别存储。使用受限的加密介质，另在独立的密钥保管位置保存实际主密钥。以下示例只适用于默认的 `config/master.key`。外置密钥、分散挂载或旧版自定义路径，须先按实际布局调整备份和恢复清单。

在同一私密 Bash 会话中分段执行，关闭命令跟踪，准备 GNU tar 和 SQLite 命令行工具。将 `/mnt/private-backups` 换成已挂载的私有备份目录，放在运行目录、源码和构建上下文之外。检查失败立即停下，保留现场。

```bash
set -euo pipefail
set -C
umask 077
backup=$(mktemp -d /mnt/private-backups/link42.XXXXXXXXXXXX)
printf '本次备份目录 %s\n' "$backup"
```

### 从 Docker 命名卷备份

先定位原容器，确认项目名、镜像、挂载和端口属于目标实例。切勿根据当前检出目录猜测卷名。

```bash
docker container ls -a --filter label=com.docker.compose.service=controller \
  --format '{{.ID}} {{.Names}} {{.Image}} {{.Ports}}'
```

将 `old_id` 替换为上一步的容器 ID。目标镜像应在停机前构建或导入并核实。下例给新旧镜像各保留一个独立标签，不依赖可变的 `latest`。

```bash
old_id=替换为旧容器ID
test "$(docker container inspect -f '{{index .Config.Labels "com.docker.compose.service"}}' "$old_id")" = controller
project=$(docker container inspect -f '{{index .Config.Labels "com.docker.compose.project"}}' "$old_id")
old_volume=$(docker container inspect -f '{{range .Mounts}}{{if and (eq .Destination "/link42") (eq .Type "volume")}}{{.Name}}{{end}}{{end}}' "$old_id")
old_image=$(docker container inspect -f '{{.Image}}' "$old_id")
[[ "$project" =~ ^[a-z0-9][a-z0-9_-]*$ && -n "$old_volume" ]]
docker volume inspect -f '{{.Name}}' "$old_volume"
docker container inspect -f '{{range .Mounts}}{{println .Type .Name .Destination}}{{end}}' "$old_id"
printf '%s\n' "$project" "$old_volume" "$old_image" | tee "$backup/origin.txt"
release_id=$(cat /proc/sys/kernel/random/uuid)
previous_image="link42/controller:rollback-$release_id"
candidate_image="link42/controller:0.7.0-$release_id"
printf '%s\n' "$previous_image" "$candidate_image" > "$backup/images.txt"
docker image tag "$old_image" "$previous_image"
docker image save "$previous_image" > "$backup/previous-image.tar"
docker build -f Dockerfile.controller -t "$candidate_image" .
```

确认是原项目下的单一 `/link42` 卷，内部仅有 `data`、`config`。如有嵌套挂载、独立配置卷或可写层中的数据，先单独保全并核对。进入维护窗口后执行以下操作。临时容器只读访问旧卷，禁网并关闭[容器日志](https://docs.docker.com/reference/cli/docker/container/run/#logging-drivers---log-driver)，归档流直接写入私有文件。

```bash
docker container stop --time 40 "$old_id"
active=$(docker container ls -q --filter "volume=$old_volume")
test -z "$active"
docker volume inspect -f '{{.Name}}' "$old_volume"
docker run --rm --pull never --network none --read-only --log-driver none \
  --user 0:0 --cap-drop ALL --cap-add DAC_OVERRIDE --security-opt no-new-privileges:true \
  --mount "type=volume,src=$old_volume,dst=/link42,readonly,volume-nocopy" \
  --entrypoint sh "$candidate_image" -ec '
    cd /link42
    extra=$(find . -mindepth 1 -maxdepth 1 ! -name data ! -name config -print -quit)
    test -z "$extra"
    test -s data/link42.db
    test -s config/master.key
    tar -cpf - data config
  ' > "$backup/runtime.tar"
```

日常冷备份也可复用此流程，工具镜像可选已核验的本地 0.7.0 镜像。若本次只备份，完成[校验](#校验恢复点)后启动原容器并复查就绪状态。升级则继续保持停写。

### 从 systemd 或旧绑定目录备份

使用 root 维护会话。以下代码按原版 systemd 模板布局编写，先备份 unit、覆盖文件和受限环境文件。等服务停止后再保存包含旧库的程序目录和依赖。记录旧目录的数值属主和模式，供回退时还原。

```bash
systemctl stop link42-api.service
test "$(systemctl show -p ActiveState --value link42-api.service)" = inactive
old_db=/opt/link42/link42.db
old_config=/link42/config
test -s "$old_db"
test -s "$old_config/master.key"
mkdir "$backup/data"
cp -a -- "$old_config" "$backup/config"
for suffix in '' -wal -shm -journal; do
  if test -e "$old_db$suffix"; then
    cp -a -- "$old_db$suffix" "$backup/data/link42.db$suffix"
  fi
done
tar -C "$backup" -cpf "$backup/runtime.tar" data config
```

保留原程序目录中的历史升级快照和其他自定义文件。若从旧 Docker 绑定目录备份，先停止对应容器并确认无其他写入者，改用 `tar -C /opt/link42 -cpf "$backup/runtime.tar" data config`。0.7.0 systemd 日常冷备份在停服后改用 `tar -C /var/lib/link42-controller -cpf "$backup/runtime.tar" data config`，校验后启动原服务。

### 校验恢复点

只处理来自受信备份介质、目录结构已经核对的归档。检查归档不含符号链接、硬链接、特殊文件或异常路径。保存校验值和版本清单，并将备份复制到独立的受限存储。恢复时使用首次备份留存的校验文件，切勿重算后当作原校验值。

```bash
# 仅在制作备份时生成一次
test -s "$backup/runtime.tar"
(
  cd "$backup"
  shopt -s nullglob
  sha256sum -- *.tar *.txt > SHA256SUMS
)
# 每次恢复前核对
(cd "$backup" && sha256sum --check SHA256SUMS)
tar -tvf "$backup/runtime.tar" | awk '$1 !~ /^[-d]/ {exit 1}'
tar -tf "$backup/runtime.tar" data/link42.db config/master.key
```

在备份目录内新建检查用副本，使用 SQLite 命令行工具只读校验。以下业务统计适用于 0.6.34 和 0.7.0。更早的库按实际表结构核对。`integrity_check` 应返回 `ok`，[外键违规数](https://www.sqlite.org/pragma.html#pragma_foreign_key_check)应为 0。结果异常先保全原库并处理，不要上线。

```bash
check_dir=$(mktemp -d "$backup/check.XXXXXXXX")
tar --extract --keep-old-files --no-same-owner -C "$check_dir" -f "$backup/runtime.tar" data
sqlite3 -bail -readonly "$check_dir/data/link42.db" <<'SQL'
PRAGMA integrity_check;
SELECT 'foreign_key_errors', count(*) FROM pragma_foreign_key_check;
SELECT 'nodes', count(*) FROM nodes;
SELECT 'wireguard_interfaces', count(*) FROM wg_interfaces;
SELECT 'wireguard_peers', count(*) FROM wg_peers;
SELECT 'connections', count(*) FROM connections;
SELECT 'tasks', count(*) FROM agent_tasks;
SELECT 'samples', count(*) FROM link_monitor_samples;
SQL
```

## Docker 卷迁移与恢复

这里保留原卷及权限，用归档填充独立的新卷。禁止对旧卷就地递归改属主、覆盖解包、执行带删卷选项的停机命令或清理未挂载卷。若是异机恢复，先载入已核验的目标镜像，并按部署记录设置 `backup`、`project` 和 `candidate_image`。从旧绑定目录首次切到 Compose 时选择未占用的项目名。

### 将数据还原到空卷

每次尝试都分配新卷。只允许一次性维护容器调整此次创建的空挂载点，解包本身以 `10001:10001` 进行。若检查失败，保留失败副本并查明原因。

```bash
(cd "$backup" && sha256sum --check SHA256SUMS)
restore_id=$(cat /proc/sys/kernel/random/uuid)
target_volume="link42-runtime-$restore_id"
if docker volume inspect "$target_volume" >/dev/null 2>&1; then exit 1; fi
docker volume create --label "io.link42.restore=$restore_id" "$target_volume"
test "$(docker volume inspect -f '{{index .Labels "io.link42.restore"}}' "$target_volume")" = "$restore_id"
restore_mount="type=volume,src=$target_volume,dst=/link42,volume-nocopy"
volume_helper=(docker run --rm --pull never --network none --read-only --log-driver none
               --security-opt no-new-privileges:true --cap-drop ALL --mount "$restore_mount" --entrypoint sh)
"${volume_helper[@]}" --user 0:0 --cap-add CHOWN "$candidate_image" -ec '
  cd /link42
  first=$(find . -mindepth 1 -print -quit)
  test -z "$first"
  chmod 0700 .
  chown 10001:10001 .
'
"${volume_helper[@]}" -i --user 10001:10001 "$candidate_image" -ec '
  umask 077
  cd /link42
  tar --extract --keep-old-files --no-same-owner -f -
  test -s data/link42.db
  test -w data/link42.db
  test -s config/master.key
  test -r config/master.key
  test -w data
  test -w config
' < "$backup/runtime.tar"
```

若沿用绑定挂载，同样先建立独立的专用空目录。在容器的 UID 映射下为新目录设置 `10001:10001` 和 `0700`，以运行身份恢复并验证读写权限。注意 rootless Docker、用户命名空间映射和 SELinux 标签。不要改动原目录或直接操作 Docker 的内部存储路径。

### 锁定项目、镜像和卷再切换

保存下列覆盖文件和完整启动参数，后续管理都使用相同的项目名和文件组合。此处假定已在 `/etc/link42/controller.env` 准备好[配置](#配置与主密钥)。[外部卷](https://docs.docker.com/reference/compose-file/volumes/#external)缺失时 Compose 会报错，避免误建空库。保留原项目名也不能省略覆盖文件，否则可能重新挂回旧卷。

[`create`](https://docs.docker.com/reference/cli/docker/compose/create/) 可能替换已停止的原容器。执行前再次确认已保存原部署参数、旧镜像和所有挂载之外的必要文件。先创建容器，核实挂载、镜像和身份后再启动。

```bash
volume_file="/etc/link42/compose-$restore_id.yml"
candidate_id=$(docker image inspect -f '{{.Id}}' "$candidate_image")
export LINK42_BIND_ADDRESS=127.0.0.1
(set -C
cat > "$volume_file" <<YAML
services:
  controller:
    image: "$candidate_image"
volumes:
  link42-runtime:
    external: true
    name: "$target_volume"
YAML
)
controller_compose=(docker compose --env-file /etc/link42/controller.env -p "$project"
                    -f deploy/docker-compose.yml -f "$volume_file")
"${controller_compose[@]}" config --quiet
"${controller_compose[@]}" create --no-build controller
new_id=$("${controller_compose[@]}" ps --all --quiet controller)
actual=$(docker container inspect -f '{{range .Mounts}}{{if eq .Destination "/link42"}}{{.Name}}{{end}}{{end}}' "$new_id")
test "$actual" = "$target_volume"
test "$(docker container inspect -f '{{.Image}}' "$new_id")" = "$candidate_id"
test "$(docker container inspect -f '{{.Config.User}}' "$new_id")" = 10001:10001
"${controller_compose[@]}" start controller
"${controller_compose[@]}" port controller 8000
```

核对端口只映射到预期回环地址，然后做[切换验收](#切换验收与回退)。记录 `project` 和 `volume_file` 的实际值，后续会话需用它们重新定义 `controller_compose`。

## systemd 旧库迁移与恢复

停止原服务并完成[原库备份](#从-systemd-或旧绑定目录备份)。保留旧程序目录、虚拟环境、unit、覆盖文件和依赖，按[新装说明](#systemd-新装)在独立、干净的程序目录准备新版本。单机使用模板固定路径时，先离线保留整个旧 `/opt/link42`，再在新的同名实际目录构建。旧环境文件中指向 `/opt/link42/link42.db` 的参数会覆盖新模板，切换前逐项核对。

先创建或核实 `link42` 系统用户和组。下例用 root 维护会话执行，`mkdir` 遇到已存在的目标即停止。恢复已有 0.7.0 实例时使用全新目标机，或先封存原状态目录，禁止将两次快照混在一起。

```bash
(cd "$backup" && sha256sum --check SHA256SUMS)
state=/var/lib/link42-controller
mkdir -m 0700 "$state"
chown link42:link42 "$state"
runuser -u link42 -- sh -ec '
  umask 077
  cd "$1"
  tar --extract --keep-old-files --no-same-owner -f -
  test -s data/link42.db
  test -w data/link42.db
  test -s config/master.key
  test -r config/master.key
  test -w data
  test -w config
' sh "$state" < "$backup/runtime.tar"
```

部署已合并的新版 unit 和受限环境文件后执行 `systemctl daemon-reload`、`systemctl start link42-api.service`。确认实际进程用户为 `link42`，日志中的数据库和配置目录均指向 `/var/lib/link42-controller`。保留旧机或旧进程停机状态。

## 切换验收与回退

### 在恢复外部流量前

1. 检查启动日志中的版本和存储路径。0.7.0 会先检查数据库、迁移历史和已有密文。升级时生成同目录 `link42.previous-version.db`，随后按顺序执行迁移。结构修订、敏感存储标记和主控版本在同一 SQLite 事务提交。自动快照会转换部分历史明文，下一次升级可能轮换它。**回退使用停机时保存的原版归档。**
2. 检查 `/api/health`、`/api/ready`、首页、静态资源和受限接口。用原账号登录，核对站点标题、Logo、主控地址、节点 ID、双端连接、端口台账、任务历史及监测样本。检查已有配置能够正常读取，无须触发部署。
3. 需要离线核查时，再从已停写的新版数据制作独立检查副本，重做完整性、外键和业务数量核对。用 `SELECT revision, name FROM link42_schema_revisions ORDER BY revision` 核对 `1 legacy_schema`、`2 monitor_targets_and_tasks`、`3 legacy_timestamps`、`4 connection_cleanups`、`5 node_controller_url` 和 `6 agent_upgrade_batches`。旧表有重复项时，检查日志中的归档计数及按需创建的 `link42_legacy_conflicts`。多出的 Peer 等冲突行会加密归档，同名接口可能增加 `-legacy-` 后缀。不要直接把归档写回活动表。
4. 先恢复受控的节点访问，观察既有节点认证、心跳、任务回执及两端状态。Agent 协议仍为 1，升级主控无需统一重装节点或轮换令牌。确认状态后再恢复管理员写入和第三方访问。新 Agent 的分批升级另见[升级说明](agent-versioning-and-upgrade.md)。

### 在隔离环境演练回退

使用合成测试数据，先记录旧版登录、节点、连接及任务情况，再走一遍停机备份、升级、验收和回退。演练时至少验证一次错误主密钥会阻止已加密库启动，只修改测试副本。随后从原归档再恢复一份独立副本，保留错误现场和升级后的测试库。

- **systemd** 在隔离测试机恢复原程序、unit、环境和原文件权限。按原版模板将归档内 `data/link42.db` 及附属文件放回 `/opt/link42/`，将 `config` 恢复到 `/link42/config`。恢复自定义布局时以记录为准。启动旧服务并校验原登录和业务数据，避免让旧模板的全接口监听暴露到外网。
- **Docker** 在隔离测试机上将 `backup` 指向测试归档所在目录。下例仅适用于本地 Docker Engine 和 0.6.34 默认镜像。它新建独立目录，使用[仅回环网络](https://docs.docker.com/engine/network/drivers/none/)验证旧版存活探针。需要浏览器验证时，在隔离机上另用一份副本，仅发布回环端口，沿用原参数和密钥来源。

```bash
(
  set -euo pipefail
  umask 077
  (cd "$backup" && sha256sum --check SHA256SUMS)
  docker image load -i "$backup/previous-image.tar"
  previous_image=$(head -n 1 "$backup/images.txt")
  original_id=$(sed -n '3p' "$backup/origin.txt")
  test "$(docker image inspect -f '{{.Id}}' "$previous_image")" = "$original_id"
  trial=$(mktemp -d /var/tmp/link42-rollback.XXXXXXXX)
  tar --extract --keep-old-files --no-same-owner -C "$trial" -f "$backup/runtime.tar" data config
  test -s "$trial/data/link42.db"
  test -s "$trial/config/master.key"
  probe=$(docker run -d --pull never --network none \
    --mount "type=bind,src=$trial,dst=/link42" "$previous_image")
  trap 'docker container stop --time 40 "$probe" >/dev/null' EXIT
  docker exec "$probe" python -c 'import http.client, time
for attempt in range(60):
    client = http.client.HTTPConnection("127.0.0.1", 8000, timeout=3)
    try:
        client.request("GET", "/api/health")
        if client.getresponse().status == 200:
            print("旧版存活检查通过")
            break
    except (OSError, http.client.HTTPException):
        pass
    finally:
        client.close()
    time.sleep(1)
else:
    raise SystemExit("旧版未响应，请检查隔离实例日志")'
)
```

**正式回退**时先阻断写入并停止新主控，封存失败库、配置、日志和已执行任务记录。用匹配的旧镜像或程序、原参数和升级前完整归档恢复到独立位置。禁止让旧程序直接打开升级后的库。若切换后已有新写入，恢复早期快照会遗漏这些写入，也无法撤销节点上已执行的动作。先核对两端实际配置、任务、令牌轮换与撤销记录，处理差异和待执行任务后才恢复接入。

## 巡检与故障排查

```bash
base=http://127.0.0.1:8000
curl -qfsS --noproxy '*' --max-time 5 "$base/api/health"
curl -qfsS --noproxy '*' --max-time 5 "$base/api/ready"
curl -qsS --noproxy '*' --max-time 5 -o /dev/null -w '%{http_code}\n' "$base/api/metrics"
```

| 检查项 | 预期与处置 |
| --- | --- |
| `GET /api/health` | `200` 和 `{"status":"ok"}` 表明进程可响应。 |
| `GET /api/ready` | `200` 和 `{"status":"ready"}` 表明可以读取匹配的数据库版本。未就绪时保持入口关闭。镜像每 30 秒检查一次，超时 5 秒，启动宽限 60 秒，连续 3 次失败标记不健康。 |
| `GET /api/metrics` | 匿名访问应得 `401`。在已登录的同源浏览器查看 JSON。`uptime_seconds`、`in_flight`、`completed` 分别表示已运行秒数、在途数和已完成数。`response_classes` 按状态码类别计数。`mean_duration_ms` 是平均响应毫秒数，`slow_requests` 统计耗时至少 1 秒的请求，含响应体发送时间。进程重启后重新计数。 |
| `GET /api/tasks` | 仅管理员可读。用任务中心按状态、节点和队列定位任务，`overdue` 表示已超过期限。查询本身不会重新下发任务。 |

默认 Compose 使用 `docker compose -f deploy/docker-compose.yml logs --since 15m --tail 200 controller`，迁移后使用 `"${controller_compose[@]}" logs --since 15m --tail 200 controller`。systemd 使用 `sudo journalctl -u link42-api.service --since '15 min ago' --no-pager`。Compose 的 `json-file` 每个文件上限 10 MiB，最多 5 个文件。systemd 按主机 journal 策略保留。限制日志访问，分享前再次脱敏。

应用日志输出 JSON。记录失败请求的时间和响应头 `X-Request-ID`，查找相同 `request_id` 的 `route`、`http_status`、`duration_ms` 与异常类型。普通快速成功请求在 `DEBUG` 级别记录。Uvicorn 访问日志默认关闭。计划停机给进程至少 40 秒，Uvicorn 优雅退出超时为 30 秒。

| 症状 | 优先检查 |
| --- | --- |
| `unable to open database file` 或权限拒绝 | 检查真实挂载、目录遍历权、数据库及父目录读写权、锁文件、磁盘空间和实际运行用户。只修复已确认的独立副本。 |
| 主密钥缺失、认证失败、未知迁移或库版本较新 | 停止重试，核对原版、原库和密钥来源。保持迁移账本和既有备份完整。 |
| 存活正常但就绪失败，或 `503` | 查看迁移进度、数据库锁和空间，排查同时启动的其他实例。大库启动期间不要循环重启。写请求结果不明时先核对任务及节点状态，避免自动重放。 |
| 登录后立即失效、`403` 或 `429` | 核对 HTTPS、Cookie、代理链和是否有另一会话登录。Cookie 写请求需 `X-Link42-CSRF: 1`。限流时按 `Retry-After` 等待，检查是否把所有客户端识别为同一代理。 |
| 就绪通过但首页、下载或节点失败 | 核对 Web 和资源目录、清单、代理、证书和节点可达的主控地址。检查 [Agent 运行状态](agent-runtime.md)，不要先轮换全部凭据。 |
