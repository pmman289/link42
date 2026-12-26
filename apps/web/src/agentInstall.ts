/** 节点必须能访问此地址。与安装器一致，只接受 HTTP(S) 主机和可选端口。 */
export function normalizeControllerUrl(value: string): string | null {
  const text = value.trim();
  const origin = /^https?:\/\/([a-z0-9_][a-z0-9_.-]*|\[[a-f0-9:.]+(?:%[a-z0-9_.-]+)?\])(?::[0-9]+)?\/?$/i.exec(text);
  if (text.length > 255 || text.includes("..") || !origin) return null;
  try {
    // 浏览器 URL 解析器不接受 IPv6 作用域。仅在语法检查时移除，交给节点时保留原文。
    const url = new URL(text.replace(/%[a-z0-9_.-]+(?=\])/i, ""));
    if (!url.hostname || (url.port && Number(url.port) < 1)) return null;
    // 拒绝被浏览器自动展开的缩写、八进制等 IPv4 写法。
    if (/^[0-9.]+$/.test(url.hostname) && url.hostname !== origin[1].replace(/\.$/, "")) return null;
    return text.replace(/\/$/, "").replace(/^https?:/i, url.protocol);
  } catch {
    return null;
  }
}

function shellArg(value: string): string {
  return `'${value.replace(/'/g, "'\\''")}'`;
}

function installCommand(controllerUrl: string, nodeId: number, openwrt: boolean, credentials: string): string {
  const baseUrl = normalizeControllerUrl(controllerUrl);
  if (!baseUrl || !Number.isSafeInteger(nodeId) || nodeId < 1) return "";
  const protocol = baseUrl.startsWith("https://") ? "https" : "http";
  // 仅执行完整的 HTTP 200 响应。trap 和 umask 只作用于子 shell。
  return [
    "(umask 077 && installer=$(mktemp /tmp/link42-agent.XXXXXX) &&",
    `trap 'rm -f "$installer"' 0 && trap 'exit 1' HUP INT TERM &&`,
    "code=$(curl -qfsS --max-redirs 0 --globoff --proto", shellArg("=" + protocol),
    "--connect-timeout 15 --max-time 120 --max-filesize 1048576",
    `-o "$installer" -w '%{http_code}' ${shellArg(`${baseUrl}/sh/link42-agent.sh`)}) &&`,
    '[ "$code" = 200 ] && [ -s "$installer" ] &&',
    openwrt ? "env" : "sudo env",
    `LINK42_SERVER_URL=${shellArg(baseUrl)}`,
    `LINK42_NODE_ID=${shellArg(String(nodeId))}`,
    credentials, 'sh "$installer")',
  ].join(" ");
}

/** 控制台只生成交互式命令。令牌在终端由安装脚本直接读取，不参与命令构造。 */
export function buildAgentPromptCommand(controllerUrl: string, nodeId: number, openwrt: boolean): string {
  return installCommand(controllerUrl, nodeId, openwrt, "LINK42_AGENT_TOKEN_PROMPT=1");
}

/** 保留原有环境变量调用契约。此旧格式含明文令牌，交互页面必须改用 buildAgentPromptCommand。 */
export function buildAgentInstallCommand(controllerUrl: string, nodeId: number, token: string, openwrt: boolean): string {
  if (!token || /[\u0000-\u001f\u007f]/.test(token)) return "";
  return installCommand(controllerUrl, nodeId, openwrt, `LINK42_AGENT_TOKEN=${shellArg(token)}`);
}
