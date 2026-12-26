import type { AgentTaskStatus } from "./types";
import { StaleRequestError } from "./requestGeneration";
import { uniqueList } from "./formValues";

type ApiValidationIssue = {
  msg?: string;
  loc?: Array<string | number>;
  type?: string;
};

// 判断未知值是否为普通对象。
function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

// 把后端错误响应整理成前端提示文本。
export function formatApiError(status: number, body: string, fallback: string): string {
  // FastAPI 错误通常放在 detail 字段，这里转成用户能直接理解的提示。
  try {
    const parsed = JSON.parse(body);
    if (typeof parsed.detail === "string") {
      return `${status}: ${translateApiDetail(parsed.detail)}`;
    }
    if (isRecord(parsed.detail) && typeof parsed.detail.message === "string") {
      const conflicts: unknown[] = Array.isArray(parsed.detail.conflicts) ? parsed.detail.conflicts : [];
      const owners = conflicts.filter(isRecord).map((item) => [item.address, item.node_name, item.interface_name, item.cidr, item.note].filter(Boolean).join(" · "));
      return `${status}: ${parsed.detail.message}${owners.length ? "\n" + [...new Set(owners)].join("\n") : ""}`;
    }
    if (Array.isArray(parsed.detail)) {
      return `${status}: ${parsed.detail
        .map(formatValidationIssue)
        .join("; ")}`;
    }
  } catch {
    // 非 JSON 响应直接走下面的兜底文本。
  }
  const detail = /^\s*</.test(body) ? fallback : body.trim().slice(0, 900);
  return `${status}: ${translateApiDetail(detail || fallback)}`;
}

// 把 Pydantic 校验错误整理成中文提示。
function formatValidationIssue(item: unknown): string {
  if (!isRecord(item)) return "请求参数校验失败";
  const issue = item as ApiValidationIssue;
  const message = translateApiDetail(issue.msg || issue.type || "请求参数校验失败");
  const field = validationFieldLabel(issue.loc);
  return field ? `${field}：${message}` : message;
}

// 将后端校验路径转换成用户能理解的字段名。
function validationFieldLabel(loc: ApiValidationIssue["loc"]): string {
  if (!Array.isArray(loc)) return "";
  const labels: Record<string, string> = {
    username: "用户名",
    password: "密码",
    new_password: "新密码",
    controller_url: "主控访问地址",
    agent_controller_url: "Agent 主控地址",
    site_title: "站点标题",
    name: "名称",
    endpoint_ips: "入口地址",
    topology_endpoint: "拓扑展示地址",
    github_proxy_url: "GitHub 代理地址",
    listen_port: "监听端口",
    endpoint_port: "入口端口",
    allowed_ips: "允许路由",
    persistent_keepalive: "保活间隔",
    range_start: "起始端口",
    range_end: "结束端口",
    port: "端口",
    purpose: "用途",
    resource_key: "配置文件",
    content: "配置内容",
    protocol_type: "连接协议",
    peer_node_id: "对端节点",
    local_interface_name: "本端接口名称",
    peer_interface_name: "对端接口名称",
    local_outer_ip: "本端对外地址",
    peer_outer_ip: "对端对外地址",
    local_bind_ip: "本端实际绑定 IP",
    local_remote_ip: "本端连接对端 IP",
    peer_bind_ip: "对端实际绑定 IP",
    peer_remote_ip: "对端连接本端 IP",
    local_tunnel_ips: "本端隧道地址",
    peer_tunnel_ips: "对端隧道地址",
    local_routes: "本端经隧道路由",
    peer_routes: "对端经隧道路由",
    mtu: "MTU",
    gre_key: "GRE Key",
    ttl: "TTL",
    risk_accepted: "风险确认",
  };
  const field = [...loc].reverse().find((part) => typeof part === "string" && part !== "body");
  return typeof field === "string" ? labels[field] || field : "";
}

const API_DETAIL_MESSAGES: Record<string, string> = {
  "change plan interface has changed or been deleted; generate a new plan": "配置已变化或已删除，请重新生成部署计划",
  "take over imported config before modifying it": "请先接管这份导入配置",
  "invalid runtime status": "Agent 返回的接口状态无效",
  "agent is offline": "Agent 离线，节点当前不能执行部署或扫描任务",
  "node is offline": "节点离线，暂时不能执行插件任务",
  "node name already exists": "节点名称已存在",
  "node not found": "节点不存在",
  "not found": "内容不存在",
  "node has unfinished connection tasks": "节点仍有连接任务待完成，请在清理完成后删除节点",
  "node has unresolved connection cleanups": "请先在任务中心处理该节点未完成的连接清理",
  "interface name reserved by unresolved cleanup": "该名称仍有未完成的清理，请先在任务中心处理",
  "cleanup confirmation changed": "清理记录已更改，请刷新任务中心后核对",
  "cleanup still in progress": "清理任务仍在进行中，请等待节点回执",
  "cleanup backend changed": "节点管理方式已经改变，请先核对节点配置",
  "cleanup task no longer matches this connection": "任务与原连接实例不匹配，已阻止清理，请人工核对节点",
  "cleanup dependency unavailable": "前置任务尚未结束或已不可用，请核对节点上的接口与服务",
  "only offline nodes can be retired": "节点当前未离线，已阻止退役。请刷新节点列表。",
  "node retirement preview changed": "节点或关联资源已变化，请重新查看退役影响并确认。",
  "invalid retirement endpoints": "连接端点数量异常，已取消退役。请先检查关联连接。",
  "interface name reserved by pending rename": "该名称仍在节点上使用，请先完成原接口改名部署",
  "interface name reserved by active task": "节点还有任务正在操作该接口，请等待任务完成后再用此名称",
  "interface cleanup is still in progress": "接口正在停止或清理，请稍后重试",
  "wireguard config must be deployed before refresh": "请先部署此配置，再刷新节点状态",
  "no available WireGuard listen port": "没有空闲的 WireGuard 监听端口，请核对节点端口台账和可用范围",
  "invalid middleware instance": "无法确认中间件实例，请核对原连接和节点配置",
  "import source has changed or is missing": "节点上的配置已变化或已移除，请撤销观察并重新扫描后再操作",
  "agent no longer supports WireGuard file checks": "节点已不支持 WireGuard 文件检查，请核对 Agent 版本及运行环境",
  "agent no longer supports WireGuard UCI checks": "节点已不支持 UCI 归属检查，请核对 Agent 版本及运行环境",
  "agent no longer supports legacy WireGuard rename": "节点现有版本无法继续旧版改名流程，请重新确认部署",
  "connection backend changed": "节点的网络配置方式已更改，请核对节点环境与原配置",
  "WireGuard file check was not confirmed": "节点未确认 WireGuard 文件版本，请核对部署结果",
  "WireGuard UCI check was not confirmed": "节点未确认 UCI 配置归属，请核对部署结果",
  "WireGuard ownership check is missing": "旧任务没有当前节点所需的归属检查，请核对配置并重新生成任务",
  "failed deployment does not own this WireGuard interface": "部署失败，未取得接口控制权，已阻止停止同名设备",
  "complete the imported replacement before renaming": "请先完成导入替换，再修改接口名",
  "a deployment is already active for this interface": "该接口正在部署，请等待任务完成后重试",
  "node identity changed": "节点已更换或令牌已轮换，请刷新后核对要删除的节点",
  "resource revision changed": "其他操作已更改或替换了这份配置，请重新打开核对后再提交",
  "complete the pending GRE rename before changing the interface name": "请先完成上次 GRE 改名，再修改接口名称",
  "interface name already exists on node": "该节点上已存在同名接口",
  "interface not found": "WireGuard 配置不存在",
  "peer interface not found": "对端 WireGuard 配置不存在",
  "wireguard config not found": "WireGuard 配置不存在",
  "import candidate data is invalid": "导入候选数据已损坏，请重新扫描节点",
  "managed node link is incomplete": "受管连接数据不完整，请重新创建或检查双方配置",
  "deployable wireguard config must have exactly one enabled peer":
    "可部署配置必须且只能有一个启用对端",
  "change plan not found": "部署计划不存在",
  "change plan is not draft": "该部署计划已被确认或已结束，不能重复执行",
  "change plan has no task payload": "部署计划缺少 Agent 任务内容",
  "change plan has no diff": "本次没有需要下发的配置变化",
  "wireguard config must be deployed before start": "WireGuard 配置需要先部署再启动",
  "OpenWrt UCI nodes do not support wg-quick import scan": "OpenWrt/UCI 节点不支持 wg-quick 文件导入扫描",
  "wireguard interface must be stopped before delete": "删除前必须先断开对应 WireGuard 连接",
  "peer node must be different": "请选择另一个节点作为对端",
  "local node has no endpoint address": "当前节点缺少可作为入口的地址",
  "peer node has no endpoint address": "对端节点缺少可作为入口的地址",
  "local endpoint address is not registered on node": "本端入口地址不属于当前节点",
  "peer endpoint address is not registered on node": "对端入口地址不属于所选节点",
  "at least one endpoint address is required": "本端或对端至少需要填写一个入口地址",
  "udp2raw server endpoint address is required": "udp2raw 服务端侧需要填写可连接的入口地址",
  "udp2raw server listen port is required": "请填写 udp2raw 服务端监听端口",
  "udp2raw client listen port is required": "请填写 udp2raw 客户端本地监听端口",
  "udp2raw server side requires WireGuard listen port": "udp2raw 服务端所在节点必须填写 WireGuard 监听端口",
  "udp2raw client listen port conflicts with WireGuard listen port on the same node": "udp2raw 客户端本地监听端口不能与同机 WireGuard 监听端口相同",
  "udp2raw UDP server port conflicts with WireGuard listen port on the same node": "UDP 模式下，udp2raw 服务端会话端口不能与同机 WireGuard 监听端口相同",
  "udp2raw server listen address must match outer IP version": "udp2raw 服务端监听地址必须与连接服务端 IP 使用相同的 IPv4 或 IPv6 地址族",
  "agent does not support udp2raw ICMP mode": "当前 Agent 版本不支持 udp2raw ICMP/ICMPv6 模式，请升级双方 Agent 后重试",
  "IPv6 WireGuard MTU must be at least 1280": "使用 IPv6 接口地址时，WireGuard MTU 不能小于 1280",
  "mimic requires endpoint address on both sides": "启用 mimic 时双方入口地址都必须填写",
  "mimic requires WireGuard listen port on both sides": "启用 mimic 时双方 WireGuard 监听端口都必须填写",
  "mimic peer endpoint port is required": "mimic 对端入口需要填写端口，或填写对端监听端口",
  "mimic local endpoint port is required": "mimic 本端入口需要填写端口，或填写本端监听端口",
  "mimic local bind interface is required": "请选择本端 mimic 出口网卡",
  "mimic peer bind interface is required": "请选择对端 mimic 出口网卡",
  "wireguard tool is not installed": "主控缺少 wg 工具，无法自动生成密钥",
  "managed node links are deployed directly": "受管连接由系统直接下发，不使用部署计划",
  "use managed link operation": "受管连接需要使用双端操作",
  "wireguard config is not a managed node link": "该配置不是受管节点连接",
  "local imported endpoint does not point to peer node": "本端导入配置的入口地址不指向所选对端节点",
  "peer imported endpoint does not point to local node": "对端导入配置的入口地址不指向当前节点",
  "node has wireguard configs": "节点下仍有 WireGuard 配置，请先删除所有配置",
  "node has connections": "节点仍有关联连接，请先删除该节点的所有连接",
  "connection not found": "连接不存在",
  "use wireguard API for WireGuard connections": "WireGuard 连接请使用 WireGuard 配置入口操作",
  "IPv6 GRE MTU must be at least 1280": "使用 IPv6 隧道地址时，GRE 的 MTU 不能小于 1280",
  "invalid stored GRE endpoint": "已保存的 GRE 端点参数无效，请检查两端设置后重新保存",
  "gre connection endpoints are incomplete": "GRE 连接端点不完整，请重新创建",
  "gre risk must be accepted": "创建或修改 GRE 前需要确认风险提示",
  "gre outer addresses must be different": "GRE 双方外层地址不能相同",
  "gre endpoint local and remote addresses must be different": "同一端的 GRE 绑定 IP 和连接对端 IP 不能相同",
  "gre outer addresses must use the same IP version": "GRE 外层地址必须全部使用相同的 IPv4 或 IPv6 版本",
  "agent does not support GRE over IPv6": "节点 Agent 尚不支持 GRE over IPv6，请升级 Agent 后重试",
  "agent does not support GRE over IPv6 encaplimit control": "节点 Agent 版本过旧，无法控制 GRE over IPv6 封装限制，请升级 Agent 后重试",
  "gre ttl requires pmtu discovery": "填写 GRE TTL 时必须启用路径 MTU 探测",
  "encaplimit is only supported by GRE over IPv6": "IPv6 封装限制仅适用于 GRE over IPv6",
  "encaplimit must be between 0 and 255": "IPv6 封装限制必须在 0-255 之间",
  "protocol_type must be gre": "连接协议不匹配，请重新选择连接类型",
  "address must be IPv4": "地址必须是 IPv4",
  "CIDR value must be IPv4": "CIDR 必须使用 IPv4 地址",
  "interface name is required": "接口名称不能为空",
  "interface name must be 15 characters or fewer": "接口名称不能超过 15 个字符",
  "interface name contains unsupported characters": "接口名称只能包含字母、数字、下划线、点和短横线",
  "GRE interface name must be 10 characters or fewer": "当前节点要求 GRE 接口名称最多 10 个字符",
  "GRE interface name can only contain letters, numbers, and underscores": "GRE 接口名称只能包含字母、数字、下划线和短横线",
  "GRE key must be a number": "GRE Key 必须是数字",
  "GRE key must be between 0 and 4294967295": "GRE Key 必须在 0 到 4294967295 之间",
  "MTU must be between 576 and 9000": "MTU 必须在 576-9000 之间",
  "TTL must be between 1 and 255": "TTL 必须在 1-255 之间",
  "not authenticated": "登录已失效，请重新登录",
  "invalid credentials": "用户名或密码错误",
  "authentication required": "请登录后继续",
  "invalid username or password": "用户名或密码错误",
  "invalid agent credentials": "节点认证失败，请重新复制 Agent 启动命令",
  "controller url is required": "请填写主控访问地址",
  "controller url is required before agent upgrade": "请先在节点信息或系统设置中填写主控地址",
  "invalid agent controller URL": "请填写节点可以访问的 HTTP 或 HTTPS 主控地址",
  "username is required": "请填写用户名",
  "logo must be PNG, JPEG, or WebP": "Logo 只能上传 PNG、JPEG 或 WebP 图片",
  "logo not uploaded": "还没有上传 Logo",
  "logo file is required": "请选择要上传的 Logo 文件",
  "logo file must be no larger than 3 MiB": "Logo 文件不能超过 3 MiB",
  "invalid agent release manifest": "Agent 发布清单无效，请检查主控发布资产",
  "agent release not found": "找不到对应的 Agent 发布版本",
  "agent release asset not found": "找不到对应平台的 Agent 安装包",
  "invalid agent release asset path": "Agent 安装包路径无效",
  "agent release asset file not found": "Agent 安装包文件不存在",
  "agent self upgrade is not available": "当前节点暂不支持一键升级，请使用手动升级命令",
  "only one middleware can be enabled": "同一条连接只能启用一种中间层",
  "unsupported middleware type": "暂不支持该中间层类型",
  "middleware plugin not found": "中间层插件不存在",
  "node does not support mimic middleware": "该节点暂不支持 mimic",
  "node does not support installing mimic": "该节点暂不支持自动安装 mimic",
  "plugin not found": "插件不存在",
  "plugin action not found": "插件操作不存在",
  "agent does not support plugin version": "当前 Agent 版本过低，请升级 Agent 后再使用该插件",
  "plugin is not supported by this node": "该节点未上报插件所需能力，请升级或重启 Agent 后重试",
  "range_start must be less than or equal to range_end": "起始端口不能大于结束端口",
  "port is outside configured range": "端口不在当前台账范围内",
  "port entry already exists": "该端口记录已存在",
  "port entry not found": "端口记录不存在",
  "topology x and y must be provided together": "拓扑坐标必须同时包含横向和纵向位置",
  "replace interface not found": "要替换的导入配置不存在",
  "replace interface must be unmanaged imported config": "只能替换尚未接管的导入配置",
  "import candidate not found": "导入候选不存在",
  "candidate already imported": "该候选配置已经导入",
  "only imported interfaces need takeover": "只有导入观察记录需要接管",
  "imported config contains multiple peers and must be split before takeover":
    "导入配置包含多个对端，请先拆分成单对端配置后再接管",
  "imported config must have exactly one enabled peer before takeover":
    "导入配置必须且只能有一个启用对端后才能接管",
  "link monitor not found": "链路监测不存在",
  "invalid monitor window": "监测时间范围无效",
  "udp2raw asset not found": "找不到 udp2raw 安装资产",
  "port must be between 1 and 65535": "端口必须在 1-65535 之间",
  "CIDR value must contain prefix length": "CIDR 地址必须带前缀长度，例如 10.0.0.1/32",
  "URL must not contain whitespace or quotes": "URL 不能包含空格或引号",
  "URL must be an HTTP(S) URL without credentials, query or fragment":
    "URL 必须是 HTTP(S) 地址，不能包含用户名、密码、查询参数或片段",
  "URL port must be between 1 and 65535": "URL 端口必须在 1-65535 之间",
  "URL port is invalid": "URL 端口格式无效",
  "URL must start with http:// or https://": "URL 必须以 http:// 或 https:// 开头",
  "URL must be an absolute path or start with http:// or https://": "URL 必须是绝对路径，或以 http:// / https:// 开头",
  "controller URL must not contain a path": "主控地址只能填写站点根地址，不能包含路径",
  "invalid IPv6 address or embedded endpoint port": "请检查 IPv6 地址，端口需单独填写",
  "invalid IPv6 interface name": "IPv6 区域标识需要使用有效的接口名称",
  "invalid endpoint host label": "请检查入口地址中的主机名",
  "endpoint host is too long": "入口地址不能超过 255 个字符",
  "udp2raw password must not exceed 999 UTF-8 bytes": "共享密码不能超过 999 个 UTF-8 字节",
  "endpoint host contains unsupported characters": "Endpoint 主机包含不支持的字符",
  "endpoint address is required": "至少需要填写一个入口地址",
  "node name is required": "节点名称不能为空",
  "field must not be null": "该字段不能设置为空",
  "CIDR value must not contain control characters or IPv6 zones": "CIDR 地址不能包含控制字符或 IPv6 区域标识",
  "latency_ms must be a finite value between 0 and 3600000": "延迟必须是 0-3600000 之间的有限数字",
  "udp2raw password must not contain control characters": "udp2raw 密码不能包含控制字符",
  "agent metadata is too deeply nested or too large": "Agent 平台信息过大或嵌套过深",
  "agent metadata object has too many fields": "Agent 平台信息字段过多",
  "agent metadata field name is invalid": "Agent 平台信息字段名无效",
  "agent metadata array has too many items": "Agent 平台信息列表过长",
  "agent metadata string is invalid or too large": "Agent 平台信息包含无效或过长文本",
  "agent metadata contains a non-finite number": "Agent 平台信息包含无效数字",
  "agent metadata contains an unsupported value": "Agent 平台信息包含不支持的数据",
  "agent capability is invalid": "Agent 能力标识无效",
  "persistent_keepalive must be between 0 and 65535": "保活间隔必须在 0-65535 之间",
  "monitor target must be an IPv4 or IPv6 address": "监测目标必须是 IPv4 或 IPv6 地址",
  "interval_seconds must be between 1 and 300": "刷新频率必须在 1-300 秒之间",
  "retention_days must be between 1 and 90": "保留时间必须在 1-90 天之间",
  "server_side must be local or peer": "udp2raw 服务端位置无效",
  "udp2raw ip fields must be IPv4 or IPv6 addresses, not domain names": "udp2raw 地址必须填写 IP，不能填写域名",
  "raw_mode must be faketcp, udp, or icmp": "udp2raw 传输模式只能是 faketcp、udp 或 icmp",
  "cipher_mode must be xor, aes128cbc, or none": "udp2raw 加密模式只能是 xor、aes128cbc 或 none",
  "auth_mode must be hmac_sha1, md5, crc32, simple, or none": "udp2raw 认证模式无效，请重新选择",
  "mimic interface name contains unsupported characters": "mimic 网卡名称包含不支持的字符",
  "xdp_mode must be auto, native, or skb": "XDP 模式只能是 auto、native 或 skb",
  "mimic numeric options must be non-negative": "mimic 数值选项不能为负数",
  "mimic padding must be between 0 and 16": "mimic 填充长度必须在 0-16 之间",
  "Field required": "必填项不能为空",
  "Input should be a valid integer": "请输入有效整数",
  "Input should be a valid string": "请输入有效文本",
  "Input should be a valid list": "请输入有效列表",
  "mimic already installed": "mimic 已安装",
  "mimic install task queued": "mimic 安装任务已创建",
  "scan task already queued": "扫描任务已存在，正在等待 Agent 执行",
  "scan task queued": "扫描任务已创建，等待 Agent 执行",
  "插件任务已创建": "插件任务已创建",
  "升级任务已存在": "升级任务已存在",
  "升级任务已创建": "升级任务已创建",
};

// 把后端稳定英文错误详情翻译成中文界面提示。
export function translateApiDetail(detail: string): string {
  // 后端 detail 保持稳定英文，前端负责给中文界面补充可读提示。
  const trimmed = detail.trim();
  if (!trimmed) return "操作失败，请稍后重试";
  if (trimmed.startsWith("Value error, ")) {
    return translateApiDetail(trimmed.slice("Value error, ".length));
  }
  if (Object.prototype.hasOwnProperty.call(API_DETAIL_MESSAGES, trimmed)) return API_DETAIL_MESSAGES[trimmed];
  if (/^agent does not support task:/.test(trimmed)) {
    return "当前 Agent 版本不支持这个任务，请升级 Agent 后重试";
  }
  if (/^wireguard tool failed:/.test(trimmed)) {
    return `wg 工具执行失败：${trimmed.replace(/^wireguard tool failed:\s*/, "") || "请检查主控环境"}`;
  }
  const ipFieldMatch = trimmed.match(/^(.+) must be an IP address for (udp2raw|mimic)$/);
  if (ipFieldMatch) {
    const target = ipFieldMatch[2] === "mimic" ? "mimic" : "udp2raw";
    return `${target} 地址必须填写 IP，不能填写域名`;
  }
  const cidrMatch = trimmed.match(/^invalid CIDR value:\s*(.+)$/);
  if (cidrMatch) {
    return `CIDR 地址格式无效：${cidrMatch[1]}`;
  }
  return trimmed;
}

// 翻译普通错误文本，保留 HTTP 状态码前缀。
function translateErrorMessage(message: string): string {
  const match = message.match(/^(\d{3}):\s*(.*)$/);
  if (!match) return translateApiDetail(message);
  return `${match[1]}: ${translateApiDetail(match[2])}`;
}

// 把未知异常转成用户提示。
export function formatUserError(error: unknown): string {
  if (error instanceof StaleRequestError) return "";
  return error instanceof Error ? translateErrorMessage(error.message) : translateApiDetail(String(error));
}

// 翻译 Agent 任务返回中的常见英文信息。
export function translateTaskText(text: string): string {
  const trimmed = text.trim();
  if (!trimmed) return "";
  const translated = translateApiDetail(trimmed);
  if (translated !== trimmed) return translated;
  if (trimmed.startsWith("command failed:")) {
    return `节点命令执行失败：${trimmed.replace(/^command failed:\s*/, "")}`;
  }
  if (trimmed.startsWith("command timed out after")) {
    return "节点命令执行超时，请检查节点负载、网络或相关服务状态。";
  }
  if (trimmed.startsWith("BIRD rollback incomplete:")) {
    return "BIRD 配置未完全恢复，请核对以下文件和备份。" + trimmed.slice("BIRD rollback incomplete:".length);
  }
  if (trimmed.includes("BIRD resource changed on node")) {
    return "保存前节点上的配置文件已被其他人修改，请重新读取配置树后再合并修改。";
  }
  if (trimmed.includes("BIRD resource does not exist")) {
    return "保存前节点上的配置文件已被删除或移动，请重新读取配置树。";
  }
  if (trimmed.includes("duplicate BIRD resource")) {
    return "同一个配置文件被重复提交，请刷新后再试。";
  }
  return trimmed;
}

// 从任务结果中提取适合给用户看的错误说明。
function collectTaskMessages(value: unknown, depth = 0): string[] {
  if (depth > 3 || value == null) return [];
  if (Array.isArray(value)) {
    return value.flatMap((item) => collectTaskMessages(item, depth + 1));
  }
  if (!isRecord(value)) return [];
  const result: string[] = [];
  for (const key of ["error", "message", "reason", "stderr", "stdout"]) {
    const text = value[key];
    if (typeof text === "string" && text.trim()) {
      result.push(text.trim());
    }
  }
  for (const key of ["check", "reload", "up", "down", "stop", "start", "apply", "delete_config", "health", "runtime"]) {
    if (key in value) {
      result.push(...collectTaskMessages(value[key], depth + 1));
    }
  }
  return result;
}

// 限制节点输出长度，避免弹窗变成日志转储。
function clampTaskText(text: string): string {
  return text.length > 900 ? `${text.slice(0, 900)}\n...（内容较长，已截断）` : text;
}

// 将 Agent 任务结果整理成可读提示。
export function formatTaskResultForUser(result: Record<string, unknown> | null | undefined, fallback = "任务执行失败"): string {
  if (!result || Object.keys(result).length === 0) return fallback;
  const details: string[] = [];
  if (result.status === "cancelled") {
    details.push("任务已取消。");
  }
  if (result.valid === false) {
    details.push("配置校验未通过，节点没有应用这次修改。");
  }
  if (result.applied === false && result.restored === true) {
    details.push("写入失败后已恢复原配置。");
  }
  const messages = uniqueList(
    collectTaskMessages(result)
      .map(translateTaskText)
      .map(clampTaskText)
      .filter(Boolean),
  ).slice(0, 6);
  return uniqueList([fallback, ...details, ...messages]).join("\n\n");
}

// 整理插件任务失败结果，优先展示用户能处理的原因。
export function formatPluginTaskError(task: AgentTaskStatus, fallback = "插件任务执行失败"): string {
  const result = task.result || {};
  const reload = isRecord(result.reload) ? result.reload : null;
  const messages: string[] = [];
  const error = typeof result.error === "string" ? result.error : "";
  if (error.startsWith("BIRD rollback incomplete:")) {
    return translateTaskText(error);
  } else if (error.includes("BIRD resource changed on node")) {
    messages.push("保存前节点上的配置文件已被其他人修改，请重新读取配置树后再合并修改。");
  } else if (error.includes("BIRD resource does not exist")) {
    messages.push("保存前节点上的配置文件已被删除或移动，请重新读取配置树。");
  } else if (error.includes("duplicate BIRD resource")) {
    messages.push("同一个配置文件被重复提交，请刷新后再试。");
  }
  if (reload && Number(reload.returncode) !== 0) {
    messages.push("birdc configure 执行失败，已恢复本次写入的配置文件。");
  }
  return uniqueList([fallback, ...messages, ...formatTaskResultForUser(result, fallback).split("\n\n")]).join("\n\n");
}
