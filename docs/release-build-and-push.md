# 构建、验收和发布主控镜像

主控镜像内置 Web、API、WireGuard 工具、Agent 安装脚本及升级资源、UDP2RAW 安装脚本及白名单二进制。节点只需访问主控即可取得这些资源。构建和验收命令应在获准的隔离构建环境中执行。本文命令以仓库根目录为起点。

## 按目标选择入口

| 目标 | 命令 | 是否推送 |
| --- | --- | --- |
| 从干净检出直接构建 | `docker build -f Dockerfile.controller -t link42/controller:local .` | 否 |
| 首次本地部署 | `docker compose -f deploy/docker-compose.yml up -d --build` | 否 |
| 在本地准备并检查发布资源，再构建镜像 | `IMAGE_NAME=link42/controller:local scripts/controller/build-image.sh` | 否 |
| 运行发布前测试及临时空卷验收 | `VERIFY_ONLY=1 IMAGE_REPO=link42/controller scripts/controller/publish-dockerhub.sh` | 否 |
| 完整发布到已授权仓库 | `scripts/controller/publish-dockerhub.sh` | 是，默认包含 latest |
| 仅构建和推送指定标签 | `scripts/controller/push-image.sh <tag>` | 是，跳过测试和容器验收 |
| 导出本地镜像 | `scripts/controller/export-image.sh <tag>` | 否 |

仅打算试用时请使用前四种入口。构建阶段可能下载基础镜像及编译依赖。正式推送需要登录仓库并具备写入权限。不要将生产数据库、运行目录、节点凭据或 Docker 登录凭据放入构建上下文。

## 直接从源码构建

Docker 需要 BuildKit，Compose 需要支持项目使用的构建参数和挂载选项。默认的 `agent-build` 阶段使用 Linux amd64 的 Python 3.11、binutils 与 PyInstaller 构建 x64 程序并生成源码包。其他架构的构建机需要 amd64 模拟支持。主控的运行镜像按目标平台构建。后端用 `deploy/controller.lock` 中带哈希的依赖，Web 使用 `npm ci` 和锁文件。构建无需预先生成 `dist` 或在宿主机安装 Node。

Compose 默认将面板绑定到 `127.0.0.1:8000`。首次安装创建独立运行卷。访问前先确认就绪，再从终端查看首次登录信息。不要把该文件或命令输出提交到仓库或日志系统。

```bash
docker compose -f deploy/docker-compose.yml ps
curl -qfsS --noproxy '*' http://127.0.0.1:8000/api/ready
docker compose -f deploy/docker-compose.yml exec controller cat /link42/config/initial-admin-password
```

主控以 UID/GID `10001:10001` 运行。运行卷挂载到 `/link42`，数据库位于 `/link42/data`，主密钥和配置位于 `/link42/config`。升级已有实例前先停写并备份原数据库、配置和主密钥，确认原路径及文件可供该身份读写。不要把新的空卷当作原实例升级，也不要对共享目录递归修改权限。回滚时使用旧镜像和匹配的整套备份。

## 使用本地预制发布资源

Linux 脚本环境需要 Bash、Python 3.11 或更高版本、binutils 和 Docker。完整发布还需要 Git、curl、可用的 Docker Buildx、项目 Python 测试依赖和获准运行产物测试的隔离环境。可用独立虚拟环境安装测试依赖。

```bash
python3 -m venv .venv
.venv/bin/python -m pip install '.[dev]'
git status --short --branch
git diff --check
```

`build-image.sh` 自动运行 Agent 准备流程。需要检查中间结果时可逐步操作。

```bash
scripts/agent/prepare-release-assets.sh
.venv/bin/python scripts/agent/verify-release-assets.py dist/controller-agent-releases --current
SKIP_PREPARE_AGENT_RELEASES=1 IMAGE_NAME=link42/controller:local scripts/controller/build-image.sh
```

脚本选择 `--build-arg LINK42_AGENT_ASSETS=agent-prepared`，从 `dist/controller-agent-releases` 读取已准备的资源。即便跳过准备，构建前和镜像构建过程中仍会检查资源。校验覆盖安装脚本、UDP2RAW 白名单、版本、协议、平台、文件大小、SHA-256、源码归档和清单外多余文件。服务器运行目录中的实际安装资源位于 `/opt/link42/releases/agent` 和 `/opt/link42/plugins/udp2raw/assets`。

旧版缓存缺少当前源码指纹，或者当前版本资源缺失时，先运行 `REBUILD_AGENT_RELEASES=1 scripts/agent/prepare-release-assets.sh`。空清单不能用于发布。详细限制见 [Agent 构建指南](agent-binary-build.md)。

## 在推送前验收

```bash
export IMAGE_REPO=link42/controller
export IMAGE_TAG="$(date -u +%Y%m%d-%H%M%S)"
VERIFY_ONLY=1 scripts/controller/publish-dockerhub.sh
```

完整流程先执行 Shell 语法检查、Python 测试与编译检查、容器内前端测试及生产构建、Git 空白检查。随后构建镜像并记住本次镜像 ID，验收成功后才进入推送流程。`VERIFY_ONLY=1` 在本地验收后退出。

1. 验收脚本在本轮随机名称上创建带归属标签的临时空卷。一次性容器关闭网络，根文件系统只读，权限限制为调整挂载根目录的属主。它先检查目录为空，再将该挂载点交给 `10001:10001`。初始化和主控两个容器均使用 `volume-nocopy`，确保主控自行创建数据与配置目录。
2. 主控容器以镜像默认身份启动，使用只读根文件系统、临时 `/tmp` 和随机回环端口。验收覆盖匿名访问保护、面板、健康与就绪探针、首次登录及受保护的发布清单。
3. 初始凭据通过管道交给本地验证进程。登录令牌只用于回环地址的清单请求。匿名下载检查对比安装脚本、通用下载、固定版本、所有自升级平台和 UDP2RAW 文件。校验器拒绝重定向并按块计算摘要。
4. 正常退出或失败时，清理逻辑按本次标签确认资源归属。设置 `TEST_CONTAINER`、`TEST_VOLUME` 只改变随机名称的前缀。已有用户卷不参与验证。

## 明确授权后推送

只在准备发布的隔离环境中执行本节。先复核工作区和目标仓库。以下示例把 `your-dockerhub-user` 替换为有写入权限的实际命名空间。建议先发唯一标签，记录输出中的 `仓库@sha256摘要`。

```bash
docker login
export IMAGE_REPO=your-dockerhub-user/link42
export IMAGE_TAG="$(date -u +%Y%m%d-%H%M%S)"
PUSH_LATEST=0 scripts/controller/publish-dockerhub.sh
```

需要同步更新 `latest` 时，运行完整发布脚本并保留默认的 `PUSH_LATEST=1`。它检查镜像标签是否仍对应验收过的本地镜像，推送指定标签，再将同一镜像标记并推送为 `latest`。两个标签的远端摘要均须有效且一致。摘要不符时先确认是否有并发发布，核对远端实际状态。仓库推送可能已经成功，脚本不会自动回退远端标签。

`scripts/release-all.sh` 从 `IMAGE_TAG` 读取标签并调用完整发布入口。快捷入口 `push-image.sh` 共用构建阶段与完整性校验，只推送一个标签，适用于已经有独立验收流程的构建系统。所有入口可用 `--help` 查看用法。额外参数和未知选项会报错。仅本地验收请设置 `VERIFY_ONLY=1`，不支持 `--dry-run`。

### 配置优先级

可复制 `scripts/release.env.example` 到 `scripts/release.env`。**该文件按受信任的 Bash 脚本加载，其中的命令会以构建用户的权限执行。** 只加载自己审核过的内容。该文件必须是当前用户或 root 所有的普通文件，不允许组或其他用户写入。建议设置为 0600。不要在其中保存注册表令牌或密码。手工导出的同名环境变量优先于配置文件，显式传入的标签优先于 `IMAGE_TAG`。

| 变量 | 作用 |
| --- | --- |
| `IMAGE_REPO`、`IMAGE_TAG` | 默认仓库为 `pmman/link42`。完整发布默认时间标签，普通构建与快捷推送默认 latest。 |
| `IMAGE_NAME` | 单独构建或导出时覆盖完整镜像名。发布入口按仓库和标签选择构建及推送目标。 |
| `VERIFY_ONLY=1` | 只运行本地验收，不推送。必须启用 `LOCAL_VERIFY`。 |
| `SKIP_CONTROLLER=1` | 仅对 `scripts/release-all.sh` 生效，跳过整个主控发布流程。所有开关参数均使用 0 或 1。 |
| `PUSH_LATEST=0` | 关闭附加 latest 标签。若主标签本身就是 latest，仍会推送该主标签。 |
| `REBUILD_AGENT_RELEASES=1` | 重新编译 Agent。 |
| `SKIP_PREPARE_AGENT_RELEASES=1` | 使用已有预制资源，仍严格校验。 |
| `SKIP_VERIFY=1`、`LOCAL_VERIFY=0` | 分别跳过前置测试、临时容器验收。仅在相同产物已完成相应独立检查时使用。 |
| `PYTHON_BIN`、`DOCKERFILE`、`LINK42_WEB_BUILD_IMAGE` | 指定解释器、构建文件、前端校验镜像。默认前端校验镜像为 `node:24-bookworm-slim`。 |

## 离线导出与部署后检查

```bash
scripts/controller/export-image.sh "$IMAGE_TAG"
docker load -i "dist/controller/link42-controller-$IMAGE_TAG.tar"
```

在构建机执行导出，将归档通过安全渠道复制到目标机后执行导入。可用 `OUTPUT` 指定导出位置，相对路径以仓库根目录为准。导出到临时文件并确认非空后替换目标文件。归档不含主控运行卷，数据迁移必须另行安排。

使用目标机已载入的镜像启动 Compose 时指定 `LINK42_IMAGE`，避免重新构建。完成后检查健康接口和匿名下载。最后一个参数应填写镜像内的 Agent 版本，可能与 Docker 标签不同。

```bash
LINK42_IMAGE="$IMAGE_REPO:$IMAGE_TAG" docker compose -f deploy/docker-compose.yml up -d --no-build
curl -qfsS --noproxy '*' http://127.0.0.1:8000/api/ready
python3 scripts/controller/verify-downloads.py https://controller.example 0.7.0
```

下载验证需直接访问主控地址，支持 IPv4、带方括号的 IPv6 和域名，不使用环境代理或重定向。遇到 404、重定向或摘要错误时检查反向代理是否原样转发 `/sh/`、`/res/` 与 `/api/`，并排查缓存和镜像内的发布清单。更多说明见 [主控托管安装资源](agent-public-deployment.md)。
