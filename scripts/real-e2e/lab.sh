#!/usr/bin/env bash
# 所有真实实验入口共享的私有目录、主控及 HTTP 边界。
LAB_DIR="$ROOT_DIR/scripts/real-e2e"
# shellcheck source=scripts/real-e2e/guard.sh
source "$LAB_DIR/guard.sh"

PYTHON_BIN="${PYTHON_BIN:-$ROOT_DIR/.venv/bin/python}"
UVICORN_BIN="${UVICORN_BIN:-$ROOT_DIR/.venv/bin/uvicorn}"

fail() {
  echo "[link42-lab] $*" >&2
  exit 1
}

require() {
  command -v "$1" >/dev/null 2>&1 || fail "missing command: $1"
}

lab_arguments() {
  (( $# == 0 )) && return 0
  if [[ $# == 1 && ( "$1" == --help || "$1" == -h ) ]]; then
    echo "Use only in an authorized disposable lab. See scripts/real-e2e/README.md for configuration."
    exit 0
  fi
  fail "no command-line arguments or dry-run mode are supported"
}

require_lab() {
  [[ "${LINK42_LAB_ISOLATED:-}" == 1 ]] ||
    fail "requires LINK42_LAB_ISOLATED=1 in an authorized disposable lab"
  local key
  # 不把调用方的主控密钥、节点身份及中间层目录继承给实验进程。
  for key in "${!LINK42_@}"; do export -n "${key?}"; done
  export -n WEB_TOKEN
  require realpath
  require stat
  [[ "$RUN_DIR" =~ ^/[A-Za-z0-9_./-]+$ && "$RUN_DIR" == "$(realpath -m -- "$RUN_DIR")" ]] ||
    fail "expected an absolute, canonical run directory without symlinks"
  [[ "$DB_PATH" == "$RUN_DIR/"* && "${DB_PATH#"$RUN_DIR/"}" =~ ^[A-Za-z0-9_-][A-Za-z0-9_.-]*\.(db|sqlite|sqlite3)$ ]] ||
    fail "database must be a .db, .sqlite or .sqlite3 file directly inside the run directory"
  [[ "$PORT" =~ ^[1-9][0-9]{0,4}$ && "$PORT" -le 65535 ]] || fail "invalid controller port"
}

# 接口名决定文件路径与服务实例名。WireGuard 必须有专用前缀，mimic 可绑定实验网卡。
validate_iface_list() {
  local iface
  for iface in $1; do
    if [[ "$2" == wg ]]; then
      [[ "$iface" =~ ^l42[A-Za-z0-9_-]{1,12}$ ]] || fail "invalid test interface name"
    else
      [[ "$iface" =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$ ]] || fail "invalid test interface name"
    fi
  done
}

# 只读取显式指定的配置。允许单行字面量及包围整项的引号，不展开任何命令或变量。
read_lab_env() {
  local file="${LINK42_REAL_ENV_FILE:-}" line key value
  [[ -n "$file" ]] || return 0
  [[ "$file" == /* ]] || fail "expected an absolute path to the lab configuration"
  lab_private_file "$file" || fail "expected an owned, regular 0600 lab configuration file"
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    [[ "$line" =~ ^[[:space:]]*(#|$) ]] && continue
    [[ "$line" == *=* ]] || fail "invalid lab configuration line"
    key="${line%%=*}"
    value="${line#*=}"
    case "$key" in
      LINK42_REAL_RUN_DIR|LINK42_REAL_DB|LINK42_REAL_HOST|LINK42_REAL_PORT|LINK42_REAL_POLL_INTERVAL|\
      LINK42_REAL_REMOTE_SSH|LINK42_REAL_LOCAL_NODE_NAME|LINK42_REAL_REMOTE_NODE_NAME|\
      LINK42_REAL_LOCAL_ENDPOINT|LINK42_REAL_REMOTE_ENDPOINT|LINK42_REAL_LOCAL_AGENT_URL|\
      LINK42_REAL_REMOTE_AGENT_URL|LINK42_REAL_LOCAL_WG_IFACES|LINK42_REAL_REMOTE_WG_IFACES|\
      LINK42_REAL_LOCAL_MIMIC_IFACES|LINK42_REAL_REMOTE_MIMIC_IFACES|LINK42_REAL_PURGE_MIMIC) ;;
      *) fail "unexpected lab configuration key" ;;
    esac
    case "$value" in
      \"*\"|\'*\') value="${value:1:-1}" ;;
      \"*|\'*) fail "unterminated lab configuration value" ;;
    esac
    if [[ ! -v "$key" ]]; then printf -v "$key" '%s' "$value"; fi
  done < "$file"
}

configure_real_lab() {
  read_lab_env
  RUN_DIR="${LINK42_REAL_RUN_DIR:-/tmp/link42-real-e2e}"
  RUN_MARKER="$RUN_DIR/.link42-real-e2e"
  DB_PATH="${LINK42_REAL_DB:-$RUN_DIR/link42.db}"
  HOST="${LINK42_REAL_HOST:-127.0.0.1}"
  PORT="${LINK42_REAL_PORT:-8016}"
  case "$HOST" in
    0.0.0.0) BASE_URL="http://127.0.0.1:$PORT" ;;
    ::) BASE_URL="http://[::1]:$PORT" ;;
    *:*) BASE_URL="http://[$HOST]:$PORT" ;;
    *) BASE_URL="http://$HOST:$PORT" ;;
  esac
  REMOTE_SSH="${LINK42_REAL_REMOTE_SSH:-}"
  LOCAL_WG_IFACES="${LINK42_REAL_LOCAL_WG_IFACES:-}"
  REMOTE_WG_IFACES="${LINK42_REAL_REMOTE_WG_IFACES:-}"
  LOCAL_MIMIC_IFACES="${LINK42_REAL_LOCAL_MIMIC_IFACES:-}"
  REMOTE_MIMIC_IFACES="${LINK42_REAL_REMOTE_MIMIC_IFACES:-}"
}

validate_real_lab() {
  validate_iface_list "$LOCAL_WG_IFACES" wg
  validate_iface_list "$REMOTE_WG_IFACES" wg
  validate_iface_list "$LOCAL_MIMIC_IFACES" mimic
  validate_iface_list "$REMOTE_MIMIC_IFACES" mimic
  require_lab
  [[ "${LINK42_REAL_PURGE_MIMIC:-0}" == 0 ]] || fail "system-wide package removal is disabled"
  [[ "$REMOTE_SSH" =~ ^([A-Za-z0-9_][A-Za-z0-9_.-]*@)?[A-Za-z0-9_:][A-Za-z0-9_.:-]*$ ]] ||
    fail "set LINK42_REAL_REMOTE_SSH to an explicit lab SSH destination"
  [[ "$HOST" =~ ^[A-Fa-f0-9:.]+$ ]] || fail "invalid controller bind address"
}

lab_ssh() {
  ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -o ForwardAgent=no \
    -o ClearAllForwardings=yes -o ForwardX11=no -o PermitLocalCommand=no \
    -o ConnectTimeout=10 -o ServerAliveInterval=10 -o ServerAliveCountMax=2 -- "$REMOTE_SSH" "$@"
}

shell_quote() {
  local value="$1"
  value=${value//\'/\'\\\'\'}
  printf "'%s'" "$value"
}

remote_guard() {
  cat "$LAB_DIR/guard.sh"
  printf '\nset -euf\numask 077\nRUN_DIR=%s\nRUN_MARKER=%s\nRUN_ID=%s\n' \
    "$(shell_quote "$RUN_DIR")" "$(shell_quote "$RUN_MARKER")" "$(shell_quote "$RUN_ID")"
}

# 保存清理边界。后续入口只比较数据，不会执行运行目录中的脚本或状态。
lab_targets() {
  printf '%q\n' "$RUN_ID" "$RUN_DIR" "$DB_PATH" "$BASE_URL" "$REMOTE_SSH" \
    "$LOCAL_WG_IFACES" "$REMOTE_WG_IFACES" "$LOCAL_MIMIC_IFACES" "$REMOTE_MIMIC_IFACES"
}

open_real_run() {
  if ! lab_private_dir "$RUN_DIR" || ! lab_private_file "$RUN_MARKER"; then
    fail "unsafe or unmarked run directory"
  fi
  RUN_ID="$(cat "$RUN_MARKER")"
  if [[ ! "$RUN_ID" =~ ^[a-f0-9]{32}$ ]] || ! lab_private_file "$RUN_DIR/targets" ||
     ! lab_targets | cmp -s - "$RUN_DIR/targets"; then
    fail "run identity or cleanup targets changed"
  fi
}

has_remote_run() {
  local record="$RUN_DIR/remote-created"
  [[ -e "$record" || -L "$record" ]] || return 1
  if ! lab_private_file "$record" || [[ "$(cat "$record")" != "$RUN_ID" ]]; then
    fail "unsafe remote run record"
  fi
}

create_lab_run() {
  [[ "${LINK42_AGENT_DRY_RUN:-0}" == 0 || "${LINK42_AGENT_DRY_RUN:-}" == false ]] ||
    fail "real lab startup does not support dry-run mode"
  [[ -x "$PYTHON_BIN" && -x "$UVICORN_BIN" ]] || fail "expected executable Python and Uvicorn"
  RUN_ID="$("$PYTHON_BIN" -c 'import secrets; print(secrets.token_hex(16))')"
  [[ "$RUN_ID" =~ ^[a-f0-9]{32}$ ]] || fail "cannot create run identity"
  # 只接受新目录，绝不 chmod、覆盖或清空已有目录。
  mkdir -m 0700 -- "$RUN_DIR" || fail "run directory must be new with an existing parent"
  lab_private_dir "$RUN_DIR" || fail "unsafe run directory"
  printf '%s\n' "$RUN_ID" > "$RUN_MARKER"
}

# 对整个目录先校验再删除，避免遇到未知文件时已删除了数据库的配套密钥。
check_lab_files() (
  local config="$RUN_DIR/controller-config" item
  local branding="$config/branding"
  for item in "$config" "$branding"; do
    if [[ -e "$item" || -L "$item" ]]; then lab_private_dir "$item" || exit 1; fi
  done
  set +f
  shopt -s nullglob dotglob
  for item in "$RUN_DIR"/* "$config"/* "$branding"/*; do
    case "$item" in
      "$config"|"$branding") continue ;;
      "$DB_PATH"|"$DB_PATH-wal"|"$DB_PATH-shm"|"$DB_PATH-journal"|\
      "$RUN_DIR/.${DB_PATH##*/}.startup.lock"|\
      "$branding/.logo.lock"|"$branding/logo.png"|"$branding/logo.jpg"|"$branding/logo.webp"|\
      "$RUN_DIR/controller.log"|"$RUN_DIR/agent-a.log"|"$RUN_DIR/agent-b.log"|\
      "$RUN_DIR/local-agent.log"|"$RUN_DIR/agent-src.tar.gz"|"$RUN_DIR/state.env"|\
      "$RUN_DIR/targets"|"$RUN_MARKER"|"$config/initial-admin-password"|"$config/master.key")
        lab_private_file "$item" || exit 1 ;;
      *) exit 1 ;;
    esac
  done
)

remove_lab_files() {
  lab_owned_run || fail "refusing to remove an unowned run directory"
  check_lab_files || fail "unexpected or unsafe files, preserving run directory"
  local config="$RUN_DIR/controller-config"
  rm -f -- "$DB_PATH" "$DB_PATH-wal" "$DB_PATH-shm" "$DB_PATH-journal" \
    "$RUN_DIR/.${DB_PATH##*/}.startup.lock" || return 1
  if [[ -d "$config" ]]; then
    if [[ -d "$config/branding" ]]; then
      rm -f -- "$config/branding/.logo.lock" "$config/branding/logo."{png,jpg,webp} || return 1
      rmdir -- "$config/branding" || return 1
    fi
    rm -f -- "$config/initial-admin-password" "$config/master.key" || return 1
    rmdir -- "$config" || return 1
  fi
  rm -f -- "$RUN_DIR/controller.log" "$RUN_DIR/agent-a.log" "$RUN_DIR/agent-b.log" \
    "$RUN_DIR/local-agent.log" "$RUN_DIR/agent-src.tar.gz" "$RUN_DIR/state.env" \
    "$RUN_DIR/targets" "$RUN_MARKER" || return 1
  rmdir -- "$RUN_DIR"
}

start_controller() {
  local uvicorn
  uvicorn="$(realpath -e -- "$UVICORN_BIN")"
  (
    # Settings 会读取工作目录的 .env，在空白实验目录启动以隔离仓库配置。
    cd "$RUN_DIR" || exit 1
    export LINK42_LAB_PROCESS="$RUN_ID:controller"
    export LINK42_DATABASE_URL="sqlite:///$DB_PATH"
    export LINK42_CONFIG_DIR="$RUN_DIR/controller-config"
    export LINK42_MASTER_KEY_FILE="$RUN_DIR/controller-config/master.key"
    # 纯 API 实验无需 Node 或预构建面板。若有入口，仍由主控检查所有关联资源。
    unset LINK42_WEB_DIST_DIR
    if [[ -f "$ROOT_DIR/apps/web/dist/index.html" && -s "$ROOT_DIR/apps/web/dist/index.html" ]]; then
      export LINK42_WEB_DIST_DIR="$ROOT_DIR/apps/web/dist"
    fi
    export PYTHONPATH="$ROOT_DIR/apps/api:$ROOT_DIR/packages"
    exec "$uvicorn" link42_api.main:app --host "$HOST" --port "$PORT" --no-proxy-headers \
      --timeout-keep-alive 65 --no-access-log
  ) > "$RUN_DIR/controller.log" 2>&1 &
  CONTROLLER_PID="$!"
  printf '%s\n' "$CONTROLLER_PID" > "$RUN_DIR/controller.pid"
}

# 仅使用指定 API，忽略个人 curl 配置和代理。凭据和请求正文不进入进程参数。
lab_curl() {
  curl -q --noproxy '*' --globoff --connect-timeout 3 --max-time 10 -fsS "$@"
}

login_json() {
  printf '%s' "$1" | "$PYTHON_BIN" -c 'import json,sys
print(json.dumps({"username":"pmman", "password":sys.stdin.read()}))'
}

node_json() {
  "$PYTHON_BIN" -c 'import json,sys
name,endpoint=sys.argv[1:]
print(json.dumps({"name":name, "hostname":name, "management_ip":endpoint,
                  "public_ip":endpoint, "endpoint_ips":[endpoint]}))' "$1" "$2"
}

json_get() {
  "$PYTHON_BIN" -c 'import json,sys
data=json.load(sys.stdin)
for key in sys.argv[1].split("."):
    data = data[int(key)] if isinstance(data, list) else data[key]
print(data)' "$1"
}

wait_for_api() {
  local attempt
  for ((attempt=0; attempt<120; attempt++)); do
    kill -0 "$CONTROLLER_PID" 2>/dev/null || break
    if lab_private_file "$RUN_DIR/controller-config/initial-admin-password" &&
       lab_curl "$BASE_URL/api/health" >/dev/null 2>&1 &&
       lab_owns_pid "$CONTROLLER_PID" controller; then
      return 0
    fi
    sleep 0.25
  done
  fail "controller did not become healthy, inspect its private log"
}

lab_login() {
  local password file="$RUN_DIR/controller-config/initial-admin-password"
  lab_private_file "$file" || fail "unsafe or missing initial password file"
  password="$(sed -n 's/^password=//p' "$file")"
  [[ -n "$password" ]] || fail "empty initial password"
  WEB_TOKEN="$(login_json "$password" | lab_curl -X POST "$BASE_URL/api/auth/login" \
    -H "content-type: application/json" --data-binary @- | json_get token)"
  [[ "$WEB_TOKEN" =~ ^[A-Za-z0-9_-]+$ ]] || fail "invalid login response"
}

api() {
  local method="$1" path="$2" body="${3:-}"
  local -a options=()
  [[ "$WEB_TOKEN" =~ ^[A-Za-z0-9_-]+$ ]] || fail "invalid web session"
  if [[ -n "$body" ]]; then
    options=(-H 'content-type: application/json' --data-binary @-)
  fi
  printf '%s' "$body" | lab_curl -X "$method" "$BASE_URL$path" \
    -H @<(printf 'authorization: Bearer %s\n' "$WEB_TOKEN") "${options[@]}"
}

wait_for_nodes_online() {
  local count attempt
  for ((attempt=0; attempt<80; attempt++)); do
    count="$(api GET /api/nodes | "$PYTHON_BIN" -c 'import json,sys
print(sum(1 for n in json.load(sys.stdin) if n["status"] == "online"))')"
    if [[ "$count" -ge 2 ]]; then return 0; fi
    sleep 0.5
  done
  fail "timed out waiting for two online nodes"
}
