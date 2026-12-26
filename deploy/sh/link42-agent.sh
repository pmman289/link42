#!/bin/sh
set +x +a
set -eu
umask 077

# Never give package managers, downloaders or version probes the node token.
unset private_token INPUT_LINK42_AGENT_TOKEN env_value env_line token
private_token="${LINK42_AGENT_TOKEN-}"
unset LINK42_AGENT_TOKEN
LINK42_AGENT_TOKEN="$private_token"
unset private_token

SCRIPT_URL="https://controller.example/sh/link42-agent.sh"
AGENT_VERSION="${LINK42_AGENT_VERSION:-latest}"
INSTALL_DIR="${LINK42_INSTALL_DIR:-/opt/link42-agent}"
BIN_PATH="${LINK42_AGENT_BIN:-/usr/local/bin/link42-agent}"
ENV_DIR="${LINK42_ENV_DIR:-/etc/link42}"
ENV_FILE="$ENV_DIR/agent.env"
SERVICE_NAME="${LINK42_AGENT_SERVICE_NAME:-link42-agent}"
MIDDLEWARE_DIR="$ENV_DIR/middleware"
UDP2RAW_CONFIG_DIR="$MIDDLEWARE_DIR/udp2raw"
UDP2RAW_BIN="${LINK42_UDP2RAW_BIN:-/usr/local/bin/udp2raw}"
UDP2RAW_LIBEXEC="/usr/local/libexec/link42-udp2raw-systemd"
MIMIC_CONFIG_DIR="$MIDDLEWARE_DIR/mimic"
MIMIC_SYSTEM_CONFIG_DIR="${LINK42_MIMIC_SYSTEM_CONFIG_DIR:-/etc/mimic}"
KEEP_MIDDLEWARE="${LINK42_KEEP_MIDDLEWARE:-0}"
POLL_INTERVAL="${LINK42_POLL_INTERVAL:-5}"
HTTP_TIMEOUT="${LINK42_HTTP_TIMEOUT:-10}"
HEARTBEAT_TIMEOUT="${LINK42_HEARTBEAT_TIMEOUT:-5}"
POLL_JITTER="${LINK42_POLL_JITTER:-0.2}"
COMMAND_TIMEOUT="${LINK42_COMMAND_TIMEOUT:-5}"
GRE_DIR="${LINK42_GRE_DIR:-/etc/link42/gre}"
LOG_LEVEL="${LINK42_LOG_LEVEL:-INFO}"
WIREGUARD_DIR="${LINK42_WIREGUARD_DIR:-/etc/wireguard}"
DRY_RUN="${LINK42_AGENT_DRY_RUN:-0}"
# Keep an untrusted release response from filling the filesystem before its
# checksum can be verified.  This matches the cap used by the in-agent
# self-upgrade path.
MAX_AGENT_DOWNLOAD_SIZE=$((512 * 1024 * 1024))
ACTION="${1:-install}"

# An inherited variable must never nominate a cleanup or rollback target.
ROLLBACK_DIR=""
INSTALL_COMMITTED=0
INSTALL_MUTATED=0
SOURCE_ACTIVATED=0
INSTALL_LOCK=""
BIN_LOCK=""
ENV_LOCK=""
UNIT_LOCK=""
tmp_file=""
tmp_sha=""
staged_source=""
staged_bin=""
staged_write=""
backup_source=""
SERVICE_WAS_ACTIVE=0
SERVICE_WAS_ENABLED=0
SERVICE_UNIT_PATH=""
REGISTERED_KEYS=""
REGISTERED_NODE_ID=""
UDP2RAW_BIN_OWNED=0

# Keep the caller's explicit values separate from values restored from an
# existing installation.  During uninstall the service environment is the
# source of truth when the original install used custom paths.
INPUT_LINK42_AGENT_SERVICE_NAME="${LINK42_AGENT_SERVICE_NAME-}"
INPUT_LINK42_INSTALL_DIR="${LINK42_INSTALL_DIR-}"
INPUT_LINK42_AGENT_BIN="${LINK42_AGENT_BIN-}"
INPUT_LINK42_ENV_DIR="${LINK42_ENV_DIR-}"
INPUT_LINK42_UDP2RAW_BIN="${LINK42_UDP2RAW_BIN-}"
INPUT_LINK42_MIMIC_SYSTEM_CONFIG_DIR="${LINK42_MIMIC_SYSTEM_CONFIG_DIR-}"
INPUT_LINK42_AGENT_UPGRADE_DIR="${LINK42_AGENT_UPGRADE_DIR-}"
INPUT_LINK42_LINK_MONITOR_WORKERS="${LINK42_LINK_MONITOR_WORKERS-}"
UPGRADE_ROOT=""
UPGRADE_DIR=""
MONITOR_WORKERS="${LINK42_LINK_MONITOR_WORKERS:-8}"

log() {
  printf '%s\n' "[link42-agent] $*"
}

fail() {
  printf '%s\n' "[link42-agent] ERROR: $*" >&2
  exit 1
}

need_env() {
  [ -n "$2" ] || fail "missing required environment variable: $1"
}

valid_agent_version() {
  [ "${#1}" -le 32 ] || return 1
  case "$1" in ''|*[!0-9A-Za-z.+-]*) return 1 ;; esac
  printf '%s\n' "$1" | LC_ALL=C grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+([-+][A-Za-z0-9.+-]+)?$'
}

# POSIX shell 校验，无需先安装 Python；与主控一样仅接受无路径的 HTTP(S) URL。
configure_download_urls() {
  controller_url="${LINK42_SERVER_URL:-}"
  controller_url="${controller_url%/}"
  case "$controller_url" in
    *[[:cntrl:]]*|*' '*) fail "invalid controller URL" ;;
  esac
  scheme="$(printf '%s' "${controller_url%%:*}" | tr '[:upper:]' '[:lower:]')"
  controller_url="$scheme:${controller_url#*:}"
  case "$controller_url" in
    http://*) authority="${controller_url#http://}" ;;
    https://*) authority="${controller_url#https://}" ;;
    *) fail "LINK42_SERVER_URL must be an absolute HTTP(S) URL" ;;
  esac
  # Accept host names, IPv4 and bracketed IPv6, including IPv4-mapped IPv6.
  # URL userinfo, paths and curl's glob syntax must never reach the downloader.
  if ! printf '%s\n' "$authority" | LC_ALL=C awk '
    function ipv4(s, fields, i) {
      if (split(s, fields, "[.]") != 4) return 0
      for (i=1; i<=4; i++)
        if (fields[i] !~ /^[0-9]+$/ || length(fields[i]) > 3 || fields[i]+0 > 255) return 0
      return 1
    }
    function ipv6(s, fields, n, i, groups, compressed) {
      sub(/%[A-Za-z0-9_.-]+$/, "", s)
      if (s ~ /[^0-9A-Fa-f:.]/ || s !~ /:/ || s ~ /:::/ || s ~ /^:[^:]/ || s ~ /[^:]:$/) return 0
      compressed = sub(/::/, ":_:", s)
      if (s ~ /::/) return 0
      n = split(s, fields, ":")
      for (i=1; i<=n; i++) {
        if (fields[i] == "" || fields[i] == "_") continue
        if (fields[i] ~ /^[0-9A-Fa-f]+$/ && length(fields[i]) <= 4) groups++
        else if (i == n && ipv4(fields[i])) groups += 2
        else return 0
      }
      return compressed ? groups < 8 : groups == 8
    }
    {
      host=$0
      if (match(host, /:[0-9]+$/)) {
        port=substr(host, RSTART+1)+0
        if (port < 1 || port > 65535) exit 1
        host=substr(host, 1, RSTART-1)
      }
      if (host ~ /^\[[0-9A-Za-z_.:%-]+\]$/) {
        if (!ipv6(substr(host, 2, length(host)-2))) exit 1
      } else {
        sub(/[.]$/, "", host)
        if (length(host) > 253 || host !~ /^[A-Za-z0-9_][A-Za-z0-9_.-]*$/ || host ~ /[.][.]/) exit 1
        if (host ~ /^[0-9.]+$/ && host ~ /[.]/ && !ipv4(host)) exit 1
      }
    }
  '; then
    fail "invalid HTTP(S) controller host or port"
  fi
  LINK42_SERVER_URL="$controller_url"
  SCRIPT_URL="$controller_url/sh/link42-agent.sh"
  # LINK42_RES_BASE_URL is deprecated and deliberately ignored.
  RES_BASE_URL="$controller_url/res/link42"
}

shell_quote() {
  printf "%s" "$1" | sed "s/'/'\\\\''/g; 1s/^/'/; \$s/\$/'/"
}

systemd_quote() {
  printf '"'
  printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/%/%%/g'
  printf '"'
}

systemd_exec_quote() {
  # ExecStart also expands environment variables; $$ denotes a literal $.
  systemd_quote "$1" | sed 's/\$/$$/g'
}

systemd_env_file_path() {
  # EnvironmentFile= takes one literal absolute path, not a shell word.
  # Wrapping it in quotes makes systemd treat the leading quote as part of
  # the filename and ignore the file. Only escape systemd specifiers here.
  printf '%s' "$1" | sed 's/%/%%/g'
}

normalize_install_path() {
  case "$1" in
    *[[:cntrl:]]*) fail "installation paths must not contain control characters" ;;
  esac
  # Normalize lexical components before checking destructive cleanup targets.
  # Inspect the original path first so normalization cannot conceal a symlink.
  reject_symlink_path "$1"
  remaining_path="$1"
  case "$remaining_path" in
    /*) ;;
    *) remaining_path="$(pwd)/$remaining_path" ;;
  esac
  normalized_path=""
  while [ -n "$remaining_path" ]; do
    component="${remaining_path%%/*}"
    case "$remaining_path" in
      */*) remaining_path="${remaining_path#*/}" ;;
      *) remaining_path="" ;;
    esac
    case "$component" in
      ''|.) ;;
      ..) normalized_path="${normalized_path%/*}" ;;
      *) normalized_path="$normalized_path/$component" ;;
    esac
  done
  printf '%s\n' "${normalized_path:-/}"
}

reject_symlink_path() (
  path="$1"
  case "$path" in
    /*) ;;
    *) path="$(pwd)/$path" ;;
  esac
  while [ "$path" != "/" ] && [ -n "$path" ]; do
    [ ! -L "$path" ] || fail "path must not contain a symbolic link: $path"
    path="${path%/*}"
    [ -n "$path" ] || path=/
  done
)

reject_dangerous_path() {
  case "$1" in
    /|/bin|/boot|/dev|/etc|/home|/lib|/lib64|/opt|/proc|/root|/run|/sbin|/sys|/tmp|/usr|/usr/local|/var|/var/lib|/dev/*|/proc/*|/sys/*|/etc/init.d|/etc/systemd|/etc/systemd/system|/usr/bin|/usr/sbin|/usr/local/bin|/usr/local/sbin|/usr/local/lib|/var/log|/var/tmp)
      fail "refusing to use a system root as an installation path: $1"
      ;;
  esac
}

validate_service_name() (
  LC_ALL=C
  case "$1" in
    ''|[!A-Za-z0-9]*|*[!A-Za-z0-9_.-]*) fail "invalid service name" ;;
  esac
  [ "${#1}" -le 64 ] || fail "service name must not exceed 64 characters"
)

# Legacy env files may be readable by other users. Never use paths or service
# credentials from a file they can change. Linux and BusyBox both support ls -n.
check_owned_path() (
  path="$1"
  visibility="${2:-trusted}"
  process_metadata="$(LC_ALL=C ls -ldn "/proc/$$" 2>/dev/null)" || process_metadata=""
  owner="$(printf '%s\n' "$process_metadata" | awk '{print $3}')"
  [ -n "$owner" ] || owner="$(id -u)"
  metadata="$(LC_ALL=C ls -ldn "$path")" || fail "cannot inspect ownership: $path"
  printf '%s\n' "$metadata" | awk -v owner="$owner" -v visibility="$visibility" '
    NR == 1 {
      if ($3 != owner && $3 != 0) exit 1
      if (substr($1, 6, 1) == "w" || substr($1, 9, 1) == "w") exit 1
      if (visibility == "single" && ($2 != 1 || substr($1, 1, 1) != "-")) exit 1
      if (visibility == "private" && ($2 != 1 || substr($1, 1, 10) !~ /^-r[w-]-------$/)) exit 1
      ok=1
    }
    END { if (!ok) exit 1 }
  ' || fail "unsafe file owner or permissions: $path"
)

check_install_directory() (
  path="$(normalize_install_path "$1")"
  reject_symlink_path "$path"
  while [ "$path" != / ]; do
    if [ -e "$path" ]; then
      [ -d "$path" ] || fail "expected an installation directory: $path"
      if [ "$path" != /tmp ] && [ "$path" != /var/tmp ]; then check_owned_path "$path"; fi
    fi
    path="${path%/*}"
    [ -n "$path" ] || path=/
  done
)

check_regular_target() {
  reject_symlink_path "$1"
  [ ! -e "$1" ] || [ -f "$1" ] || fail "expected a regular file: $1"
}

check_managed_file() {
  check_regular_target "$1"
  if [ -f "$1" ]; then check_owned_path "$1" single; fi
}

read_token_file() (
  secret_path="$(normalize_install_path "$1")"
  [ -f "$secret_path" ] || fail "LINK42_AGENT_TOKEN_FILE must be a regular file"
  check_install_directory "$(dirname "$secret_path")"
  check_owned_path "$secret_path" private
  size="$(wc -c < "$secret_path")"
  [ "$size" -le 1025 ] || fail "invalid token file size"
  # Accept one literal token, optionally followed by a single line feed.
  LC_ALL=C
  token=""
  if IFS= read -r token < "$secret_path"; then size=$((size - 1)); fi
  [ "$size" -eq "${#token}" ] || fail "token file must contain exactly one line"
  printf '%s' "$token"
)

prompt_agent_token() (
  # The installer itself may be arriving over stdin.
  command -v stty >/dev/null 2>&1 || fail "interactive input requires stty; use LINK42_AGENT_TOKEN_FILE instead"
  tty_mode="$(stty -g </dev/tty)" || fail "LINK42_AGENT_TOKEN_PROMPT requires a terminal"
  trap 'stty "$tty_mode" </dev/tty; printf "\n" >/dev/tty' EXIT
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM
  stty -echo </dev/tty || fail "cannot disable terminal echo"
  printf 'Link42 Agent token: ' >/dev/tty
  IFS= read -r token </dev/tty || fail "could not read Agent token"
  printf '%s' "$token"
)

resolve_agent_token() {
  case "${LINK42_AGENT_TOKEN_PROMPT:-0}" in
    1)
      if [ -n "$INPUT_LINK42_AGENT_TOKEN" ] || [ -n "${LINK42_AGENT_TOKEN_FILE:-}" ]; then
        fail "set only one explicit Agent token source"
      fi
      LINK42_AGENT_TOKEN="$(prompt_agent_token)"
      ;;
    0)
      if [ -n "${LINK42_AGENT_TOKEN_FILE:-}" ]; then
        [ -z "$INPUT_LINK42_AGENT_TOKEN" ] || fail "set only one explicit Agent token source"
        LINK42_AGENT_TOKEN="$(read_token_file "$LINK42_AGENT_TOKEN_FILE")"
      fi
      ;;
    *) fail "LINK42_AGENT_TOKEN_PROMPT must be 0 or 1" ;;
  esac
  need_env LINK42_AGENT_TOKEN "$LINK42_AGENT_TOKEN"
  case "$LINK42_AGENT_TOKEN" in
    *[[:space:][:cntrl:]]*) fail "Agent token must not contain whitespace or control characters" ;;
  esac
  [ "$(printf '%s' "$LINK42_AGENT_TOKEN" | wc -c)" -le 1024 ] || fail "Agent token exceeds 1024 bytes"
}

validate_agent_settings() {
  need_env LINK42_SERVER_URL "${LINK42_SERVER_URL-}"
  need_env LINK42_NODE_ID "${LINK42_NODE_ID-}"
  case "$LINK42_NODE_ID" in
    ''|*[!0-9]*) fail "LINK42_NODE_ID must be a positive integer" ;;
  esac
  # Compare strings after zero padding to avoid awk rounding near 2^63.
  if ! printf '%s\n' "$LINK42_NODE_ID" | LC_ALL=C awk '
    { sub(/^0+/, ""); if (!length || length > 19 || (length == 19 && ("n" $0) > "n9223372036854775807")) exit 1 }
  '; then fail "LINK42_NODE_ID must be a positive integer below 2^63"; fi
  if [ "$AGENT_VERSION" != latest ]; then
    valid_agent_version "$AGENT_VERSION" || fail "invalid LINK42_AGENT_VERSION"
  fi
  case "$POLL_INTERVAL$MONITOR_WORKERS" in *[!0-9]*) fail "invalid poll interval or worker count" ;; esac
  if ! [ "$POLL_INTERVAL" -ge 1 ] 2>/dev/null || ! [ "$POLL_INTERVAL" -le 3600 ] 2>/dev/null; then
    fail "LINK42_POLL_INTERVAL must be between 1 and 3600"
  fi
  [ "$MONITOR_WORKERS" -gt 0 ] 2>/dev/null || fail "invalid LINK42_LINK_MONITOR_WORKERS"
  for option in "$HTTP_TIMEOUT" "$HEARTBEAT_TIMEOUT" "$POLL_JITTER" "$COMMAND_TIMEOUT"; do
    case "$option" in ''|*[!0-9eE+.-]*) fail "invalid timeout or jitter" ;; esac
  done
  if ! printf '%s\n' "$HTTP_TIMEOUT" "$HEARTBEAT_TIMEOUT" "$POLL_JITTER" "$COMMAND_TIMEOUT" | LC_ALL=C awk '
    !/^[+]?([0-9]+([.][0-9]*)?|[.][0-9]+)([eE][+-]?[0-9]+)?$/ {exit 1}
    NR == 3 {if ($0+0 < 0 || $0+0 > 1) exit 1; next}
    $0+0 <= 0 || $0+0 > 1.7976931348623157e308 {exit 1}
    NR == 1 {http=$0+0}
    NR == 2 && $0+0 > http {exit 1}
  '; then fail "timeouts must be positive, heartbeat <= HTTP timeout, jitter in [0, 1]"; fi
  case "$DRY_RUN$LOG_LEVEL" in *[!A-Za-z01]*) fail "invalid dry-run or log level" ;; esac
  DRY_RUN="$(printf '%s' "$DRY_RUN" | tr '[:upper:]' '[:lower:]')"
  LOG_LEVEL="$(printf '%s' "$LOG_LEVEL" | tr '[:lower:]' '[:upper:]')"
  case "$DRY_RUN" in 0|1|true|false) ;; *) fail "invalid LINK42_AGENT_DRY_RUN" ;; esac
  case "$LOG_LEVEL" in CRITICAL|ERROR|WARNING|INFO|DEBUG|NOTSET) ;; *) fail "invalid LINK42_LOG_LEVEL" ;; esac
  configure_download_urls
  resolve_agent_token
}

load_env_file() {
  REGISTERED_KEYS=""
  REGISTERED_NODE_ID=""
  check_regular_target "$1"
  [ -f "$1" ] || return 0
  check_install_directory "$(dirname "$1")"
  check_owned_path "$1" single
  [ "$(wc -c < "$1")" -le 65536 ] || fail "agent.env exceeds 64 KiB"
  while IFS= read -r env_line || [ -n "$env_line" ]; do
    case "$env_line" in 'export '*) env_line="${env_line#export }" ;; esac
    case "$env_line" in *=*) ;; *) continue ;; esac
    env_key="${env_line%%=*}"
    case "$env_key" in
      LINK42_SERVER_URL|LINK42_NODE_ID|LINK42_AGENT_TOKEN|LINK42_WIREGUARD_DIR|LINK42_GRE_DIR|LINK42_AGENT_DRY_RUN|LINK42_POLL_INTERVAL|LINK42_HTTP_TIMEOUT|LINK42_HEARTBEAT_TIMEOUT|LINK42_POLL_JITTER|LINK42_COMMAND_TIMEOUT|LINK42_LOG_LEVEL|LINK42_INSTALL_DIR|LINK42_AGENT_BIN|LINK42_ENV_DIR|LINK42_UDP2RAW_BIN|LINK42_MIMIC_SYSTEM_CONFIG_DIR|LINK42_AGENT_UPGRADE_DIR|LINK42_LINK_MONITOR_WORKERS|LINK42_AGENT_SERVICE_NAME|LINK42_UDP2RAW_CONFIG_DIR|LINK42_MIMIC_CONFIG_DIR) ;;
      *) continue ;;
    esac
    # Only the file can attest to an existing installation. A caller's
    # environment may contain every one of these variables as well.
    case "$REGISTERED_KEYS" in
      *":$env_key:"*) fail "duplicate setting in agent.env: $env_key" ;;
    esac
    REGISTERED_KEYS="$REGISTERED_KEYS:$env_key:"
    env_value="${env_line#*=}"
    case "$env_value" in
      \'*\')
        env_value="${env_value#\'}"; env_value="${env_value%\'}"
        env_value="$(printf '%s' "$env_value" | sed "s/'\\\\''/'/g")"
        ;;
      \"*\")
        env_value="${env_value#\"}"; env_value="${env_value%\"}"
        env_value="$(printf '%s' "$env_value" | sed 's/\\\([\\"$`]\)/\1/g')"
        ;;
    esac
    if [ "$env_key" = LINK42_NODE_ID ]; then REGISTERED_NODE_ID="$env_value"; fi
    case "$env_key" in
      LINK42_AGENT_TOKEN) LINK42_AGENT_TOKEN="$env_value" ;;
      *) export "$env_key=$env_value" ;;
    esac
  done < "$1"
  unset env_value env_line
  if [ -n "${LINK42_AGENT_SERVICE_NAME:-}" ]; then
    if [ -n "$INPUT_LINK42_AGENT_SERVICE_NAME" ] && [ "$INPUT_LINK42_AGENT_SERVICE_NAME" != "$LINK42_AGENT_SERVICE_NAME" ]; then
      fail "Agent environment belongs to another service"
    fi
    SERVICE_NAME="$LINK42_AGENT_SERVICE_NAME"
    validate_service_name "$SERVICE_NAME"
  fi
}

registered() {
  case "$REGISTERED_KEYS" in *":$1:"*) return 0 ;; *) return 1 ;; esac
}

check_registered_path() (
  registered "$1" || return 0
  [ -n "$2" ] || fail "missing registered path: $1"
  recorded_path="$(normalize_install_path "$2")"
  [ "$recorded_path" = "$3" ] || fail "path conflicts with registered Agent setting: $1"
)

select_service_unit() {
  case "$SERVICE_BACKEND" in
    systemd) SERVICE_UNIT_PATH="/etc/systemd/system/$SERVICE_NAME.service" ;;
    openrc|openwrt-procd) SERVICE_UNIT_PATH="/etc/init.d/$SERVICE_NAME" ;;
    *)
      SERVICE_UNIT_PATH=""
      if [ -e "/etc/systemd/system/$SERVICE_NAME.service" ] || [ -e "/etc/init.d/$SERVICE_NAME" ]; then
        fail "cannot safely remove an installed service without its service manager"
      fi
      ;;
  esac
}

# Compare literal, generated directives. Never source an init script or run
# an unknown binary to determine its identity. Reject duplicate directives.
unit_setting() (
  directive="$1"
  shift
  [ "$(grep -Ec "^[[:space:]]*${directive}[[:space:]]*=" "$SERVICE_UNIT_PATH")" = 1 ] || return 1
  for literal do
    if grep -Fxq "$directive=$literal" "$SERVICE_UNIT_PATH"; then return 0; fi
  done
  return 1
)

verify_agent_unit() (
  case "$SERVICE_BACKEND" in
    systemd)
      env_path="$(systemd_env_file_path "$ENV_FILE")"
      quoted_env="$(systemd_quote "$ENV_FILE")"
      set -- "$(systemd_exec_quote "$BIN_PATH")"
      case "$BIN_PATH" in *[!A-Za-z0-9._/-]*) ;; *) set -- "$@" "$BIN_PATH" ;; esac
      if ! unit_setting Description 'Link42 Agent' ||
         ! unit_setting EnvironmentFile "$env_path" "-$env_path" "$quoted_env" "-$quoted_env" ||
         ! unit_setting ExecStart "$@"; then
        fail "systemd unit does not match the Agent environment and binary"
      fi
      ;;
    openrc)
      if ! unit_setting description '"Link42 Agent"' || ! unit_setting command "$(shell_quote "$BIN_PATH")"; then
        fail "OpenRC service does not match the Agent binary"
      fi
      env_path="$(shell_quote "$ENV_FILE")"
      if grep -Eq '^[[:space:]]*AGENT_ENV_FILE[[:space:]]*=' "$SERVICE_UNIT_PATH"; then
        unit_setting AGENT_ENV_FILE "$env_path" || fail "OpenRC service uses another environment"
      else
        # 0.6.34 wrote the literal path inside start_pre().
        grep -Fxq "    load_env_file $env_path" "$SERVICE_UNIT_PATH" ||
          fail "unrecognized OpenRC service environment"
      fi
      ;;
    openwrt-procd)
      if ! unit_setting USE_PROCD 1 || ! unit_setting AGENT_ENV_FILE "$(shell_quote "$ENV_FILE")" ||
         [ "$(grep -Ec '^[[:space:]]*procd_set_param[[:space:]]+command[[:space:]]' "$SERVICE_UNIT_PATH")" != 1 ] ||
         ! grep -Fxq "  procd_set_param command $(shell_quote "$BIN_PATH")" "$SERVICE_UNIT_PATH"; then
        fail "procd service does not match the Agent environment and binary"
      fi
      ;;
  esac
)

check_service_owner() (
  owner_file="$1"
  check_managed_file "$owner_file"
  if [ -f "$owner_file" ]; then
    if [ "$(wc -c < "$owner_file")" -ne "$((${#SERVICE_NAME} + 1))" ] ||
       ! grep -Fxq "$SERVICE_NAME" "$owner_file"; then
      fail "$2 belongs to another Agent service; use a separate directory for each instance"
    fi
  fi
)

check_existing_installation() (
  check_managed_file "$ENV_FILE"
  check_managed_file "$BIN_PATH"
  check_managed_file "$ENV_DIR/load-env.sh"
  owner_file="$INSTALL_DIR/.link42-agent-owner"
  check_service_owner "$owner_file" LINK42_INSTALL_DIR
  if [ -n "$UPGRADE_DIR" ]; then
    check_service_owner "$UPGRADE_DIR/.link42-upgrade-owner" LINK42_AGENT_UPGRADE_DIR
  fi
  if [ -n "$SERVICE_UNIT_PATH" ]; then
    check_install_directory "$(dirname "$SERVICE_UNIT_PATH")"
    check_managed_file "$SERVICE_UNIT_PATH"
  fi
  if [ ! -f "$ENV_FILE" ]; then
    if [ -n "$REGISTERED_KEYS" ] || [ -e "$BIN_PATH" ] || [ -e "$ENV_DIR/load-env.sh" ] ||
       [ -e "$SERVICE_UNIT_PATH" ] || [ -e "$owner_file" ] || [ -e "$INSTALL_DIR/src" ]; then
      fail "refusing to replace files without an Agent environment; use separate Agent paths for each service"
    fi
    return 0
  fi

  check_registered_path LINK42_ENV_DIR "${LINK42_ENV_DIR-}" "$ENV_DIR"
  check_registered_path LINK42_AGENT_BIN "${LINK42_AGENT_BIN-}" "$BIN_PATH"
  check_registered_path LINK42_INSTALL_DIR "${LINK42_INSTALL_DIR-}" "$INSTALL_DIR"
  check_registered_path LINK42_UDP2RAW_BIN "${LINK42_UDP2RAW_BIN-}" "$UDP2RAW_BIN"
  check_registered_path LINK42_MIMIC_SYSTEM_CONFIG_DIR "${LINK42_MIMIC_SYSTEM_CONFIG_DIR-}" "$MIMIC_SYSTEM_CONFIG_DIR"
  check_registered_path LINK42_UDP2RAW_CONFIG_DIR "${LINK42_UDP2RAW_CONFIG_DIR-}" "$UDP2RAW_CONFIG_DIR"
  check_registered_path LINK42_MIMIC_CONFIG_DIR "${LINK42_MIMIC_CONFIG_DIR-}" "$MIMIC_CONFIG_DIR"
  if ! registered LINK42_AGENT_BIN && ! registered LINK42_AGENT_TOKEN; then
    fail "unrecognized Agent environment"
  fi
  if [ -f "$SERVICE_UNIT_PATH" ]; then
    verify_agent_unit
  elif [ -f "$BIN_PATH" ] || [ -f "$ENV_DIR/load-env.sh" ] || [ "$ACTION" != install ]; then
    if ! registered LINK42_AGENT_BIN || ! registered LINK42_INSTALL_DIR || ! registered LINK42_ENV_DIR ||
       { ! registered LINK42_AGENT_SERVICE_NAME && [ ! -f "$owner_file" ]; }; then
      fail "no matching service or registered Agent paths"
    fi
  else
    # A credentials-only legacy file is sufficient to bootstrap empty targets.
    if ! registered LINK42_SERVER_URL || ! registered LINK42_AGENT_TOKEN; then
      fail "unrecognized Agent environment"
    fi
  fi
  if [ "$ACTION" != install ] || [ ! -f "$SERVICE_UNIT_PATH" ]; then
    case "$REGISTERED_NODE_ID" in ''|*[!0-9]*) fail "unrecognized Agent environment" ;; esac
    case "$REGISTERED_NODE_ID" in *[1-9]*) ;; *) fail "unrecognized Agent environment" ;; esac
  fi
  if [ -f "$ENV_DIR/load-env.sh" ]; then
    if ! grep -Fxq 'load_env_file() {' "$ENV_DIR/load-env.sh" ||
       ! grep -Fq 'LINK42_AGENT_TOKEN' "$ENV_DIR/load-env.sh"; then
      fail "refusing to replace an unrecognized environment loader"
    fi
  fi
  if [ -f "$INSTALL_DIR/src/apps/agent/link42_agent/main.py" ] &&
     [ -f "$INSTALL_DIR/src/packages/link42_common/version.py" ]; then
    check_install_directory "$INSTALL_DIR/src"
    if [ ! -f "$owner_file" ]; then
      old_pythonpath="$(shell_quote "$INSTALL_DIR/src/apps/agent:$INSTALL_DIR/src/packages")"
      if [ ! -f "$BIN_PATH" ] || ! grep -Fxq "export PYTHONPATH=$old_pythonpath" "$BIN_PATH"; then
        fail "source directory is not linked to this Agent"
      fi
    fi
  fi
)

check_file_layout() (
  set -- "$BIN_PATH" "$ENV_FILE" "$ENV_DIR/load-env.sh" "$UDP2RAW_BIN" "$INSTALL_DIR/.link42-agent-owner"
  if [ -n "$SERVICE_UNIT_PATH" ]; then set -- "$@" "$SERVICE_UNIT_PATH"; fi
  while [ "$#" -gt 0 ]; do
    file="$1"
    shift
    for other do
      case "$other/" in "$file/"*) fail "conflicting Agent file paths" ;; esac
      case "$file/" in "$other/"*) fail "conflicting Agent file paths" ;; esac
    done
    for directory in "$INSTALL_DIR" "$ENV_DIR" "$WIREGUARD_DIR" "$GRE_DIR" "$MIMIC_SYSTEM_CONFIG_DIR" "$UPGRADE_DIR"; do
      case "$directory/" in "$file/"*) fail "Agent file conflicts with a directory" ;; esac
    done
    case "$file/" in
      "$MIDDLEWARE_DIR/"*|"$INSTALL_DIR/.link42-install.lock/"*|"$INSTALL_DIR/src/"*)
        fail "Agent file conflicts with a managed directory" ;;
    esac
    if [ -n "$UPGRADE_DIR" ]; then
      case "$file/" in "$UPGRADE_DIR/"*) fail "Agent file conflicts with the upgrade directory" ;; esac
    fi
  done
)

# File limits apply during transfer for curl AND BusyBox/GNU wget. Using 1 KiB
# blocks is conservative on POSIX shells whose ulimit -f units are 512 bytes.
download_file() (
  download_url="$1"; download_output="$2"; download_limit="$3"
  ulimit -f "$(((download_limit + 1023) / 1024))" || fail "cannot set download size limit"
  if command -v curl >/dev/null 2>&1; then
    curl -q -fsSL --max-redirs 0 --globoff --retry 2 --retry-max-time 300 \
      --connect-timeout 10 --max-time 300 --max-filesize "$download_limit" \
      "$download_url" -o "$download_output" || fail "download failed: $download_url"
  elif command -v wget >/dev/null 2>&1; then
    wget --max-redirect=0 -t 3 -T 30 -O "$download_output" "$download_url" ||
      fail "download failed; use curl or wget with --max-redirect support"
  else
    fail "curl or wget is required to download the agent"
  fi
  [ -s "$download_output" ] || fail "empty download"
  [ "$(wc -c < "$download_output")" -le "$download_limit" ] || fail "download exceeds maximum size"
)

cleanup_install() {
  cleanup_status=$?
  trap - EXIT HUP INT TERM
  if [ -n "$staged_write" ]; then rm -f "$staged_write"; staged_write=""; fi
  if [ -n "${ROLLBACK_DIR:-}" ]; then
    if [ "${INSTALL_COMMITTED:-0}" = 1 ] || rollback_install; then
      rm -rf "$ROLLBACK_DIR"
    else
      log "warning: installation rollback failed; recovery files kept at $ROLLBACK_DIR"
    fi
  fi
  [ -z "${tmp_file:-}" ] || rm -f "$tmp_file"
  [ -z "${tmp_sha:-}" ] || rm -f "$tmp_sha"
  case "$staged_source" in "$INSTALL_DIR/.src.new."??????) rm -rf "$staged_source" ;; esac
  [ -z "${staged_bin:-}" ] || rm -f "$staged_bin"
  release_install_locks
  exit "$cleanup_status"
}

install_cleanup_traps() {
  trap cleanup_install EXIT
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM
}

wait_service_ready() (
  # A single active sample may be the first iteration of a restart loop.
  attempts=0
  consecutive=0
  while [ "$attempts" -lt 6 ]; do
    sleep 1
    if "$@" >/dev/null 2>&1; then
      consecutive=$((consecutive + 1))
      if [ "$consecutive" -eq 2 ]; then return 0; fi
    else
      consecutive=0
    fi
    attempts=$((attempts + 1))
  done
  return 1
)

check_source_layout() {
  for protected in "$WIREGUARD_DIR" "$GRE_DIR" "$MIMIC_SYSTEM_CONFIG_DIR" "$INSTALL_DIR" "$UPGRADE_DIR"; do
    case "$protected/" in
      "$MIMIC_CONFIG_DIR/"*|"$UDP2RAW_CONFIG_DIR/"*) fail "configured path overlaps managed middleware" ;;
    esac
  done
  for source_tree in "$INSTALL_DIR/src" "$INSTALL_DIR/.src.bak" \
                     "$INSTALL_DIR/.link42-agent-src.new" "$INSTALL_DIR/.link42-agent-src.bak" \
                     "$INSTALL_DIR/.link42-agent-src.$SERVICE_NAME.new" "$INSTALL_DIR/.link42-agent-src.$SERVICE_NAME.bak"; do
    for protected in "$BIN_PATH" "$ENV_DIR" "$GRE_DIR" "$WIREGUARD_DIR" "$UDP2RAW_BIN" "$MIMIC_SYSTEM_CONFIG_DIR" "$UPGRADE_DIR"; do
      case "$protected/" in "$source_tree/"*) fail "configured path overlaps Agent source" ;; esac
    done
    if [ -n "$UPGRADE_DIR" ]; then
      case "$source_tree/" in "$UPGRADE_DIR/"*) fail "upgrade directory overlaps Agent source" ;; esac
    fi
  done
  reject_symlink_path "$INSTALL_DIR/src/apps/agent/link42_agent/main.py"
  reject_symlink_path "$INSTALL_DIR/src/packages/link42_common/version.py"
}

acquire_install_lock() {
  install_cleanup_traps
  (umask 022; mkdir -p "$(dirname "$INSTALL_DIR")")
  mkdir -p "$INSTALL_DIR"
  mkdir "$INSTALL_DIR/.link42-install.lock" 2>/dev/null ||
    fail "Agent install is already running or needs recovery: $INSTALL_DIR/.link42-install.lock"
  INSTALL_LOCK="$INSTALL_DIR/.link42-install.lock"
}

acquire_target_locks() {
  # A second installer may have a different install root but share a target.
  # The running Agent takes the same binary lock before scheduling a switch.
  if [ "$ACTION" = install ]; then mkdir -p "$ENV_DIR"; fi
  if [ -d "$(dirname "$BIN_PATH")" ]; then
    binary_lock="$(dirname "$BIN_PATH")/.${BIN_PATH##*/}.link42-install.lock"
    mkdir "$binary_lock" 2>/dev/null || fail "Agent binary is busy or needs recovery: $binary_lock"
    BIN_LOCK="$binary_lock"
  fi
  mkdir "$ENV_FILE.link42-install.lock" 2>/dev/null || fail "Agent environment is busy or needs recovery: $ENV_FILE"
  ENV_LOCK="$ENV_FILE.link42-install.lock"
  if [ -n "$SERVICE_UNIT_PATH" ]; then
    mkdir "$SERVICE_UNIT_PATH.link42-install.lock" 2>/dev/null ||
      fail "Agent service is busy or needs recovery: $SERVICE_UNIT_PATH"
    UNIT_LOCK="$SERVICE_UNIT_PATH.link42-install.lock"
  fi
}

release_install_locks() {
  for lock in "$UNIT_LOCK" "$ENV_LOCK" "$BIN_LOCK" "$INSTALL_LOCK"; do
    if [ -n "$lock" ]; then
      rmdir "$lock" || log "warning: failed to release Agent installation lock: $lock"
    fi
  done
  UNIT_LOCK=""
  ENV_LOCK=""
  BIN_LOCK=""
  INSTALL_LOCK=""
}

prepare_write() {
  check_regular_target "$1"
  staged_write="$(mktemp "$(dirname "$1")/.link42-write.XXXXXX")"
}

commit_write() {
  chmod "$2" "$staged_write"
  mv -f "$staged_write" "$1"
  staged_write=""
}

write_atomic() {
  prepare_write "$1"
  cat > "$staged_write"
  commit_write "$1" "$2"
}

begin_install_transaction() {
  # Downloads and package installation can take minutes. Recheck the files
  # under the install lock before making backups or contacting the service.
  acquire_target_locks
  check_existing_installation
  ROLLBACK_DIR="$(mktemp -d "$INSTALL_DIR/.rollback.XXXXXX")"
  for backup_key in bin env unit loader owner; do
    case "$backup_key" in
      bin) backup_path="$BIN_PATH" ;;
      env) backup_path="$ENV_FILE" ;;
      unit) backup_path="$SERVICE_UNIT_PATH" ;;
      loader) backup_path="$ENV_DIR/load-env.sh" ;;
      owner) backup_path="$INSTALL_DIR/.link42-agent-owner" ;;
    esac
    check_regular_target "$backup_path"
    if [ -f "$backup_path" ]; then
      check_owned_path "$backup_path"
      cp -p "$backup_path" "$ROLLBACK_DIR/$backup_key"
    fi
  done
  SERVICE_WAS_ACTIVE=0
  SERVICE_WAS_ENABLED=0
  case "$SERVICE_BACKEND" in
    systemd)
      if [ ! -f "$SERVICE_UNIT_PATH" ]; then
        # Disabled vendor units are neither active nor enabled. Never shadow one.
        registered_units="$(systemctl list-unit-files --no-legend --no-pager --plain --type=service)" ||
          fail "cannot verify systemd service ownership"
        printf '%s\n' "$registered_units" | awk -v wanted="$SERVICE_NAME.service" '$1 == wanted {exit 1}' ||
          fail "another systemd service is already registered under this name"
      fi
      systemctl is-active --quiet "$SERVICE_NAME.service" && SERVICE_WAS_ACTIVE=1
      systemctl is-enabled --quiet "$SERVICE_NAME.service" && SERVICE_WAS_ENABLED=1
      ;;
    openrc)
      rc-service "$SERVICE_NAME" status >/dev/null 2>&1 && SERVICE_WAS_ACTIVE=1
      rc-update show default 2>/dev/null | awk -v name="$SERVICE_NAME" '$1 == name { found=1 } END {exit !found}' && SERVICE_WAS_ENABLED=1
      ;;
    openwrt-procd)
      if [ -x "$SERVICE_UNIT_PATH" ]; then
        "$SERVICE_UNIT_PATH" status >/dev/null 2>&1 && SERVICE_WAS_ACTIVE=1
        "$SERVICE_UNIT_PATH" enabled >/dev/null 2>&1 && SERVICE_WAS_ENABLED=1
      fi
      ;;
  esac
  if [ ! -f "$SERVICE_UNIT_PATH" ] && { [ "$SERVICE_WAS_ACTIVE" = 1 ] || [ "$SERVICE_WAS_ENABLED" = 1 ]; }; then
    fail "another service is already registered under this name"
  fi
  INSTALL_MUTATED=1
  return 0
}

rollback_install() {
  [ "${INSTALL_MUTATED:-0}" = 1 ] || return 0
  log "installation failed; restoring previous Agent, configuration and service"
  stop_existing_service || return 1
  case "$SERVICE_BACKEND" in
    systemd) systemctl disable "$SERVICE_NAME.service" >/dev/null 2>&1 || true ;;
    openrc) rc-update del "$SERVICE_NAME" default >/dev/null 2>&1 || true ;;
    openwrt-procd) "$SERVICE_UNIT_PATH" disable >/dev/null 2>&1 || true ;;
  esac
  rollback_source_install || return 1
  for backup_key in bin env unit loader owner; do
    case "$backup_key" in
      bin) backup_path="$BIN_PATH" ;;
      env) backup_path="$ENV_FILE" ;;
      unit) backup_path="$SERVICE_UNIT_PATH" ;;
      loader) backup_path="$ENV_DIR/load-env.sh" ;;
      owner) backup_path="$INSTALL_DIR/.link42-agent-owner" ;;
    esac
    if [ -f "$ROLLBACK_DIR/$backup_key" ]; then
      rollback_tmp="$(mktemp "$(dirname "$backup_path")/.link42-restore.XXXXXX")" || return 1
      if ! cp -p "$ROLLBACK_DIR/$backup_key" "$rollback_tmp" ||
         ! mv -f "$rollback_tmp" "$backup_path"; then
        rm -f "$rollback_tmp"
        return 1
      fi
    else
      rm -f "$backup_path" || return 1
    fi
  done
  case "$SERVICE_BACKEND" in
    systemd)
      systemctl daemon-reload || return 1
      if [ "$SERVICE_WAS_ENABLED" = 1 ]; then systemctl enable "$SERVICE_NAME.service" || return 1; fi
      if [ "$SERVICE_WAS_ACTIVE" = 1 ]; then
        systemctl start "$SERVICE_NAME.service" || return 1
        wait_service_ready systemctl is-active --quiet "$SERVICE_NAME.service" || return 1
      fi
      ;;
    openrc)
      if [ "$SERVICE_WAS_ENABLED" = 1 ]; then rc-update add "$SERVICE_NAME" default || return 1; fi
      if [ "$SERVICE_WAS_ACTIVE" = 1 ]; then
        rc-service "$SERVICE_NAME" start || return 1
        wait_service_ready rc-service "$SERVICE_NAME" status || return 1
      fi
      ;;
    openwrt-procd)
      if [ "$SERVICE_WAS_ENABLED" = 1 ]; then "$SERVICE_UNIT_PATH" enable || return 1; fi
      if [ "$SERVICE_WAS_ACTIVE" = 1 ]; then
        "$SERVICE_UNIT_PATH" start || return 1
        wait_service_ready "$SERVICE_UNIT_PATH" status || return 1
      fi
      ;;
  esac
  return 0
}

is_musl_system() {
  if [ -f /etc/alpine-release ]; then
    return 0
  fi
  if command -v ldd >/dev/null 2>&1 && ldd --version 2>&1 | grep -qi musl; then
    return 0
  fi
  return 1
}

run_as_root_hint() {
  cat >&2 <<'EOF'
Usage:
controller='https://controller.example'
(
  umask 077 && installer=$(mktemp /tmp/link42-agent.XXXXXX) &&
  trap 'rm -f "$installer"' 0 && trap 'exit 1' HUP INT TERM &&
  code=$(curl -qfsS --max-redirs 0 --globoff --proto '=https' \
    --connect-timeout 15 --max-time 120 --max-filesize 1048576 \
    -o "$installer" -w '%{http_code}' "$controller/sh/link42-agent.sh") &&
  [ "$code" = 200 ] && [ -s "$installer" ] &&
  sudo env LINK42_SERVER_URL="$controller" LINK42_NODE_ID=1 LINK42_AGENT_TOKEN_PROMPT=1 sh "$installer"
)

Replace the controller URL and node ID before use. Omit sudo when running as root.
For an HTTP test controller, also set --proto '=http'.
To uninstall using a verified local copy:
  sudo sh /path/to/link42-agent.sh uninstall
EOF
}

if [ "$ACTION" = "--help" ] || [ "$ACTION" = "-h" ] || [ "$ACTION" = "help" ]; then
  run_as_root_hint
  exit 0
fi

discover_uninstall_env_file() {
  # Upgrade and uninstall use the same service-specific environment file.
  [ -n "$INPUT_LINK42_ENV_DIR" ] && return 0

  candidate=""
  unit_file="/etc/systemd/system/$SERVICE_NAME.service"
  if [ -f "$unit_file" ]; then
    check_regular_target "$unit_file"
    check_owned_path "$unit_file"
    candidate="$(sed -n 's/^EnvironmentFile=//p' "$unit_file" | head -n 1)"
    case "$candidate" in
      -*) candidate="${candidate#-}" ;;
    esac
    case "$candidate" in
      \"*\")
        candidate="${candidate#\"}"
        candidate="${candidate%\"}"
        candidate="$(printf '%s' "$candidate" | sed 's/\\\\\\"/\"/g; s/\\\\\\\\/\\\\/g')"
        ;;
    esac
    candidate="$(printf '%s' "$candidate" | sed 's/%%/%/g')"
  fi

  # OpenRC and procd templates embed the shell-quoted environment path.
  if [ -z "$candidate" ] && [ -f "/etc/init.d/$SERVICE_NAME" ]; then
    check_regular_target "/etc/init.d/$SERVICE_NAME"
    check_owned_path "/etc/init.d/$SERVICE_NAME"
    candidate="$(sed -n 's/^AGENT_ENV_FILE=//p' "/etc/init.d/$SERVICE_NAME" | head -n 1)"
    if [ -z "$candidate" ] && grep -Fxq 'description="Link42 Agent"' "/etc/init.d/$SERVICE_NAME"; then
      candidate="$(sed -n 's/^    load_env_file //p' "/etc/init.d/$SERVICE_NAME" | head -n 1)"
    fi
    case "$candidate" in
      \'*\')
        candidate="${candidate#\'}"
        candidate="${candidate%\'}"
        candidate="$(printf '%s' "$candidate" | sed "s/'\\\\''/'/g")"
        ;;
    esac
  fi

  case "$candidate" in
    /*/agent.env) ENV_DIR="$(dirname "$candidate")" ;;
  esac
}

if [ "$(id -u)" -ne 0 ]; then
  run_as_root_hint
  fail "please run as root"
fi

validate_service_name "$SERVICE_NAME"
case "$KEEP_MIDDLEWARE" in 0|1) ;; *) fail "LINK42_KEEP_MIDDLEWARE must be 0 or 1" ;; esac
discover_uninstall_env_file
ENV_DIR="$(normalize_install_path "$ENV_DIR")"
case "$ENV_DIR" in *[\[\]?*]*) fail "environment path must not contain file patterns" ;; esac
check_regular_target "$ENV_DIR/agent.env"

# A successful install records all paths needed by uninstall.  Load that
# metadata before lexical normalization so custom paths are protected and
# removed consistently. Explicit paths must agree with recorded locations.
if [ "$ACTION" = "uninstall" ] || [ "$ACTION" = "remove" ]; then
  ENV_FILE="$ENV_DIR/agent.env"
  if [ -f "$ENV_FILE" ]; then
    load_env_file "$ENV_FILE"
    [ -n "$INPUT_LINK42_INSTALL_DIR" ] || INSTALL_DIR="${LINK42_INSTALL_DIR:-$INSTALL_DIR}"
    [ -n "$INPUT_LINK42_AGENT_BIN" ] || BIN_PATH="${LINK42_AGENT_BIN:-$BIN_PATH}"
    WIREGUARD_DIR="${LINK42_WIREGUARD_DIR:-$WIREGUARD_DIR}"
    GRE_DIR="$(normalize_install_path "${LINK42_GRE_DIR:-$GRE_DIR}")"
    [ -n "$INPUT_LINK42_UDP2RAW_BIN" ] || UDP2RAW_BIN="${LINK42_UDP2RAW_BIN:-$UDP2RAW_BIN}"
    [ -n "$INPUT_LINK42_MIMIC_SYSTEM_CONFIG_DIR" ] || MIMIC_SYSTEM_CONFIG_DIR="${LINK42_MIMIC_SYSTEM_CONFIG_DIR:-$MIMIC_SYSTEM_CONFIG_DIR}"
  fi
fi
INSTALL_DIR="$(normalize_install_path "$INSTALL_DIR")"
BIN_PATH="$(normalize_install_path "$BIN_PATH")"
ENV_DIR="$(normalize_install_path "$ENV_DIR")"
WIREGUARD_DIR="$(normalize_install_path "$WIREGUARD_DIR")"
UDP2RAW_BIN="$(normalize_install_path "$UDP2RAW_BIN")"
MIMIC_SYSTEM_CONFIG_DIR="$(normalize_install_path "$MIMIC_SYSTEM_CONFIG_DIR")"
ENV_FILE="$ENV_DIR/agent.env"
MIDDLEWARE_DIR="$ENV_DIR/middleware"
UDP2RAW_CONFIG_DIR="$MIDDLEWARE_DIR/udp2raw"
MIMIC_CONFIG_DIR="$MIDDLEWARE_DIR/mimic"
reject_dangerous_path "$INSTALL_DIR"
reject_dangerous_path "$BIN_PATH"
reject_dangerous_path "$ENV_DIR"
reject_dangerous_path "$WIREGUARD_DIR"
reject_dangerous_path "$UDP2RAW_BIN"
reject_dangerous_path "$MIMIC_SYSTEM_CONFIG_DIR"
reject_symlink_path "$INSTALL_DIR"
reject_symlink_path "$BIN_PATH"
reject_symlink_path "$ENV_DIR"
reject_symlink_path "$WIREGUARD_DIR"

detect_service_backend() {
  if command -v uci >/dev/null 2>&1 && [ -f /etc/rc.common ]; then
    SERVICE_BACKEND="openwrt-procd"
  elif command -v systemctl >/dev/null 2>&1; then
    SERVICE_BACKEND="systemd"
  elif command -v rc-service >/dev/null 2>&1 && command -v rc-update >/dev/null 2>&1; then
    SERVICE_BACKEND="openrc"
  else
    SERVICE_BACKEND="none"
  fi
}

uninstall_systemd_service() {
  unit_file="/etc/systemd/system/$SERVICE_NAME.service"
  check_regular_target "$unit_file"
  [ -f "$unit_file" ] || return 0
  grep -q '^Description=Link42 Agent$' "$unit_file" || fail "refusing to uninstall an unrelated unit"
  systemctl disable --now "$SERVICE_NAME.service"
  rm -f "$unit_file"
  systemctl daemon-reload
  systemctl reset-failed "$SERVICE_NAME.service" >/dev/null 2>&1 || true
}

uninstall_openrc_service() {
  init_file="/etc/init.d/$SERVICE_NAME"
  check_regular_target "$init_file"
  [ -f "$init_file" ] || return 0
  check_owned_path "$init_file"
  grep -q '^description="Link42 Agent"$' "$init_file" || fail "refusing to uninstall an unrelated service"
  if rc-service "$SERVICE_NAME" status >/dev/null 2>&1; then rc-service "$SERVICE_NAME" stop; fi
  if rc-update show default | awk -v name="$SERVICE_NAME" '$1==name {found=1} END {exit !found}'; then
    rc-update del "$SERVICE_NAME" default
  fi
  rm -f "$init_file"
}

uninstall_openwrt_service() {
  init_file="/etc/init.d/$SERVICE_NAME"
  check_regular_target "$init_file"
  [ -f "$init_file" ] || return 0
  check_owned_path "$init_file"
  grep -q '^AGENT_ENV_FILE=' "$init_file" || fail "refusing to uninstall an unrelated service"
  if "$init_file" status >/dev/null 2>&1; then "$init_file" stop; fi
  if "$init_file" enabled >/dev/null 2>&1; then "$init_file" disable; fi
  rm -f "$init_file"
}

check_udp2raw_ownership() {
  UDP2RAW_BIN_OWNED=0
  [ -d "$UDP2RAW_CONFIG_DIR" ] || return 0
  for entry in "$UDP2RAW_CONFIG_DIR"/* "$UDP2RAW_CONFIG_DIR"/.[!.]* "$UDP2RAW_CONFIG_DIR"/..?*; do
    [ -e "$entry" ] || [ -L "$entry" ] || continue
    case "${entry##*/}" in
      server|client) check_managed_file "$entry" ;;
      *) fail "unexpected UDP2RAW configuration file; use LINK42_KEEP_MIDDLEWARE=1" ;;
    esac
  done
  # A configured binary path alone does not mean that the plugin was installed.
  quoted_binary="$(shell_quote "$UDP2RAW_BIN")"
  check_managed_file "$UDP2RAW_LIBEXEC"
  if [ -f "$UDP2RAW_LIBEXEC" ]; then
    grep -Fxq "config_dir=$(shell_quote "$UDP2RAW_CONFIG_DIR")" "$UDP2RAW_LIBEXEC" ||
      fail "UDP2RAW wrapper belongs to another installation"
    # 0.6.34 embedded the binary in exec instead of assigning bin.
    if ! grep -Fxq "bin=$quoted_binary" "$UDP2RAW_LIBEXEC" &&
       ! grep -Fxq "exec $quoted_binary \"\$@\"" "$UDP2RAW_LIBEXEC"; then
      fail "UDP2RAW wrapper uses a different binary"
    fi
    UDP2RAW_BIN_OWNED=1
  fi
  for mode in server client; do
    template="/etc/systemd/system/link42-udp2raw-$mode@.service"
    check_managed_file "$template"
    [ -f "$template" ] || continue
    if [ "$UDP2RAW_BIN_OWNED" != 1 ] || ! command -v systemctl >/dev/null 2>&1 ||
       ! grep -Fxq "Description=Link42 udp2raw $mode instance %i" "$template" ||
       ! grep -Fxq "ExecStart=$UDP2RAW_LIBEXEC $mode %i" "$template"; then
      fail "unverified UDP2RAW service template; use LINK42_KEEP_MIDDLEWARE=1"
    fi
    for override in /etc/systemd/system/link42-udp2raw-"$mode"@?*.service; do
      [ -e "$override" ] || [ -L "$override" ] || continue
      fail "unexpected instance-specific UDP2RAW service; use LINK42_KEEP_MIDDLEWARE=1"
    done
  done
  for script in /etc/init.d/link42-udp2raw-*; do
    [ -e "$script" ] || [ -L "$script" ] || continue
    check_managed_file "$script"
    suffix="${script##*/link42-udp2raw-}"
    mode="${suffix%%-*}"
    instance="${suffix#*-}"
    case "$mode" in client|server) ;; *) fail "unrecognized UDP2RAW service" ;; esac
    case "$instance" in ''|*[!A-Za-z0-9_.:-]*) fail "unrecognized UDP2RAW instance" ;; esac
    if [ "$SERVICE_BACKEND" != openwrt-procd ] || [ ! -x "$script" ] ||
       ! grep -Fxq "MODE=$(shell_quote "$mode")" "$script" ||
       ! grep -Fxq "INSTANCE=$(shell_quote "$instance")" "$script" ||
       ! grep -Fxq "CONFIG=$(shell_quote "$UDP2RAW_CONFIG_DIR/$mode")" "$script" ||
       ! grep -Fxq "UDP2RAW_BIN=$quoted_binary" "$script"; then
      fail "UDP2RAW init script belongs to another installation"
    fi
    UDP2RAW_BIN_OWNED=1
  done
}

uninstall_udp2raw_systemd() {
  if [ -f /etc/systemd/system/link42-udp2raw-server@.service ] ||
     [ -f /etc/systemd/system/link42-udp2raw-client@.service ]; then
    loaded="$(systemctl list-units --all 'link42-udp2raw-*.service' --no-legend --no-pager --plain)"
    enabled="$(systemctl list-unit-files 'link42-udp2raw-*.service' --no-legend --no-pager --plain)"
    units="$(printf '%s\n' "$loaded" "$enabled" | awk '
      $1 ~ /^link42-udp2raw-(server|client)@[A-Za-z0-9_.:-]+[.]service$/ && !seen[$1]++ {print $1}
    ')"
    for unit in $units; do
      [ -f "/etc/systemd/system/${unit%%@*}@.service" ] || continue
      [ ! -e "/etc/systemd/system/$unit" ] || fail "unexpected instance-specific UDP2RAW service"
      systemctl disable --now "$unit"
      systemctl reset-failed "$unit" >/dev/null 2>&1 || true
    done
  fi
  rm -f /etc/systemd/system/link42-udp2raw-server@.service
  rm -f /etc/systemd/system/link42-udp2raw-client@.service
  rm -f "$UDP2RAW_LIBEXEC"
  if [ "$UDP2RAW_BIN_OWNED" = 1 ] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload
  fi
}

uninstall_udp2raw_openwrt() {
  for script in /etc/init.d/link42-udp2raw-*; do
    [ -e "$script" ] || continue
    check_regular_target "$script"
    check_owned_path "$script"
    if "$script" status >/dev/null 2>&1; then "$script" stop; fi
    if "$script" enabled >/dev/null 2>&1; then "$script" disable; fi
    rm -f "$script"
  done
}

strip_mimic_filters() {
  awk '
    /^# BEGIN Link42 managed mimic filters$/ {if (inside) exit 1; inside=1; next}
    /^# END Link42 managed mimic filters$/ {if (!inside) exit 1; inside=0; next}
    !inside {print}
    END {if (inside) exit 1}
  ' "$1" || fail "invalid managed mimic block"
}

uninstall_mimic_systemd() {
  if [ -d "$MIMIC_CONFIG_DIR" ] && ! registered LINK42_MIMIC_SYSTEM_CONFIG_DIR &&
     [ "$MIMIC_SYSTEM_CONFIG_DIR" != /etc/mimic ]; then
    fail "unregistered mimic system configuration directory"
  fi
  for config in "$MIMIC_CONFIG_DIR"/* "$MIMIC_CONFIG_DIR"/.[!.]* "$MIMIC_CONFIG_DIR"/..?*; do
    [ -e "$config" ] || [ -L "$config" ] || continue
    check_install_directory "$config"
    iface="${config##*/}"
    case "$iface" in ''|*[!A-Za-z0-9_.:-]*) fail "invalid mimic interface" ;; esac
    for snippet in "$config"/* "$config"/.[!.]* "$config"/..?*; do
      [ -e "$snippet" ] || [ -L "$snippet" ] || continue
      check_managed_file "$snippet"
      case "$snippet" in
        *.conf|*.paused) ;;
        *) fail "unexpected mimic configuration file; use LINK42_KEEP_MIDDLEWARE=1" ;;
      esac
      snippet_name="${snippet##*/}"
      case "${snippet_name%.*}" in ''|.|..|*[!A-Za-z0-9_.:-]*) fail "invalid mimic instance" ;; esac
      grep -Fxq "# instance ${snippet_name%.*}" "$snippet" ||
        fail "unverified mimic snippet; use LINK42_KEEP_MIDDLEWARE=1"
    done
    system_config="$MIMIC_SYSTEM_CONFIG_DIR/$iface.conf"
    check_managed_file "$system_config"
    [ -f "$system_config" ] || continue
    if [ "$1" = check ]; then
      strip_mimic_filters "$system_config" >/dev/null
      continue
    fi
    # A system mimic instance can contain user filters alongside Link42 rules.
    # Keep the original mode and owner, and fail closed on an incomplete block.
    prepare_write "$system_config"
    cp -p "$system_config" "$staged_write"
    strip_mimic_filters "$system_config" > "$staged_write"
    if ! grep -q '^# BEGIN Link42 managed mimic filters$' "$system_config"; then
      rm -f "$staged_write"
    elif grep -q '[^[:space:]]' "$staged_write"; then
      mv -f "$staged_write" "$system_config"
      if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet "mimic@$iface.service"; then
        systemctl restart "mimic@$iface.service"
      fi
    else
      if command -v systemctl >/dev/null 2>&1; then
        systemctl disable --now "mimic@$iface.service"
        systemctl reset-failed "mimic@$iface.service" >/dev/null 2>&1 || true
      fi
      rm -f "$MIMIC_SYSTEM_CONFIG_DIR/$iface.conf"
      rm -f "$staged_write"
    fi
    staged_write=""
  done
}

uninstall_middleware() {
  if [ "$KEEP_MIDDLEWARE" = "1" ]; then
    log "keeping Link42 middleware because LINK42_KEEP_MIDDLEWARE=1"
    return 0
  fi

  if [ -d "$UDP2RAW_CONFIG_DIR" ]; then
    uninstall_udp2raw_systemd
    uninstall_udp2raw_openwrt
    rm -rf "$UDP2RAW_CONFIG_DIR"
    if [ "$UDP2RAW_BIN_OWNED" != 1 ]; then
      log "keeping unverified UDP2RAW binary"
    elif [ "$UDP2RAW_BIN" = /usr/local/bin/udp2raw ] &&
       { [ -e /etc/udp2raw/server ] || [ -e /etc/udp2raw/client ] || [ -e /usr/local/bin/udp2raw-menu ]; }; then
      log "keeping shared UDP2RAW binary for the standalone installation"
    else
      rm -f "$UDP2RAW_BIN"
    fi
  fi
  if [ -d "$MIMIC_CONFIG_DIR" ]; then
    uninstall_mimic_systemd apply
    rm -rf "$MIMIC_CONFIG_DIR"
  fi
  rmdir "$MIDDLEWARE_DIR" >/dev/null 2>&1 || true
}

uninstall_agent() {
  if [ ! -f "$ENV_FILE" ]; then
    log "no Agent environment found at $ENV_FILE; keeping unverified files"
    return 0
  fi
  check_install_directory "$INSTALL_DIR"
  check_install_directory "$(dirname "$BIN_PATH")"
  detect_service_backend
  select_service_unit
  check_file_layout
  check_source_layout
  check_existing_installation
  if [ "$KEEP_MIDDLEWARE" != 1 ]; then
    check_install_directory "$UDP2RAW_CONFIG_DIR"
    check_install_directory "$MIMIC_CONFIG_DIR"
    check_install_directory "$MIMIC_SYSTEM_CONFIG_DIR"
    check_managed_file "$UDP2RAW_BIN"
    check_install_directory "$(dirname "$UDP2RAW_BIN")"
  fi
  acquire_install_lock
  acquire_target_locks
  check_existing_installation
  if [ "$KEEP_MIDDLEWARE" != 1 ]; then
    check_udp2raw_ownership
    uninstall_mimic_systemd check
  fi
  case "$SERVICE_BACKEND" in
    systemd) uninstall_systemd_service ;;
    openrc) uninstall_openrc_service ;;
    openwrt-procd) uninstall_openwrt_service ;;
    *) log "service manager not found; removing files only" ;;
  esac

  uninstall_middleware
  rm -f "$BIN_PATH"
  rm -f "$ENV_FILE" "$ENV_DIR/load-env.sh"
  # Do not recursively remove an administrator-supplied install directory.
  if [ -f "$INSTALL_DIR/src/apps/agent/link42_agent/main.py" ] &&
     [ -f "$INSTALL_DIR/src/packages/link42_common/version.py" ]; then
    rm -rf "$INSTALL_DIR/src"
  fi
  rm -f "$INSTALL_DIR/.link42-agent-owner"
  release_install_locks
  rmdir "$ENV_DIR" >/dev/null 2>&1 || true
  rmdir "$INSTALL_DIR" >/dev/null 2>&1 || log "kept non-empty installation directory: $INSTALL_DIR"
  log "uninstalled $SERVICE_NAME"
  log "wireguard configs were not removed: $WIREGUARD_DIR"
}

case "$ACTION" in
  install)
    ;;
  uninstall|remove)
    uninstall_agent
    exit 0
    ;;
  *)
    run_as_root_hint
    fail "unknown action"
    ;;
esac

INPUT_LINK42_SERVER_URL="${LINK42_SERVER_URL-}"
INPUT_LINK42_NODE_ID="${LINK42_NODE_ID-}"
INPUT_LINK42_AGENT_TOKEN="${LINK42_AGENT_TOKEN-}"
INPUT_LINK42_WIREGUARD_DIR="${LINK42_WIREGUARD_DIR-}"
INPUT_LINK42_AGENT_DRY_RUN="${LINK42_AGENT_DRY_RUN-}"
INPUT_LINK42_POLL_INTERVAL="${LINK42_POLL_INTERVAL-}"
INPUT_LINK42_HTTP_TIMEOUT="${LINK42_HTTP_TIMEOUT-}"
INPUT_LINK42_HEARTBEAT_TIMEOUT="${LINK42_HEARTBEAT_TIMEOUT-}"
INPUT_LINK42_POLL_JITTER="${LINK42_POLL_JITTER-}"
INPUT_LINK42_COMMAND_TIMEOUT="${LINK42_COMMAND_TIMEOUT-}"
INPUT_LINK42_GRE_DIR="${LINK42_GRE_DIR-}"
INPUT_LINK42_LOG_LEVEL="${LINK42_LOG_LEVEL-}"

if [ -f "$ENV_FILE" ]; then
  load_env_file "$ENV_FILE"
  # Keep explicit input for comparison with the registered paths before any write.
  INSTALL_DIR="$(normalize_install_path "${INPUT_LINK42_INSTALL_DIR:-${LINK42_INSTALL_DIR:-$INSTALL_DIR}}")"
  BIN_PATH="$(normalize_install_path "${INPUT_LINK42_AGENT_BIN:-${LINK42_AGENT_BIN:-$BIN_PATH}}")"
  UDP2RAW_BIN="$(normalize_install_path "${INPUT_LINK42_UDP2RAW_BIN:-${LINK42_UDP2RAW_BIN:-$UDP2RAW_BIN}}")"
  MIMIC_SYSTEM_CONFIG_DIR="$(normalize_install_path "${INPUT_LINK42_MIMIC_SYSTEM_CONFIG_DIR:-${LINK42_MIMIC_SYSTEM_CONFIG_DIR:-$MIMIC_SYSTEM_CONFIG_DIR}}")"
fi

if [ -n "$INPUT_LINK42_SERVER_URL" ]; then
  LINK42_SERVER_URL="$INPUT_LINK42_SERVER_URL"
fi
if [ -n "$INPUT_LINK42_NODE_ID" ]; then
  LINK42_NODE_ID="$INPUT_LINK42_NODE_ID"
fi
if [ -n "$INPUT_LINK42_AGENT_TOKEN" ]; then
  LINK42_AGENT_TOKEN="$INPUT_LINK42_AGENT_TOKEN"
fi
if [ -n "$INPUT_LINK42_WIREGUARD_DIR" ]; then
  LINK42_WIREGUARD_DIR="$INPUT_LINK42_WIREGUARD_DIR"
fi
if [ -n "$INPUT_LINK42_AGENT_DRY_RUN" ]; then
  LINK42_AGENT_DRY_RUN="$INPUT_LINK42_AGENT_DRY_RUN"
fi
if [ -n "$INPUT_LINK42_POLL_INTERVAL" ]; then
  LINK42_POLL_INTERVAL="$INPUT_LINK42_POLL_INTERVAL"
fi
if [ -n "$INPUT_LINK42_HTTP_TIMEOUT" ]; then
  LINK42_HTTP_TIMEOUT="$INPUT_LINK42_HTTP_TIMEOUT"
fi
if [ -n "$INPUT_LINK42_HEARTBEAT_TIMEOUT" ]; then
  LINK42_HEARTBEAT_TIMEOUT="$INPUT_LINK42_HEARTBEAT_TIMEOUT"
fi
if [ -n "$INPUT_LINK42_POLL_JITTER" ]; then
  LINK42_POLL_JITTER="$INPUT_LINK42_POLL_JITTER"
fi
if [ -n "$INPUT_LINK42_COMMAND_TIMEOUT" ]; then
  LINK42_COMMAND_TIMEOUT="$INPUT_LINK42_COMMAND_TIMEOUT"
fi
if [ -n "$INPUT_LINK42_GRE_DIR" ]; then
  LINK42_GRE_DIR="$INPUT_LINK42_GRE_DIR"
fi
if [ -n "$INPUT_LINK42_LOG_LEVEL" ]; then
  LINK42_LOG_LEVEL="$INPUT_LINK42_LOG_LEVEL"
fi

WIREGUARD_DIR="$(normalize_install_path "${LINK42_WIREGUARD_DIR:-/etc/wireguard}")"
GRE_DIR="$(normalize_install_path "${LINK42_GRE_DIR:-/etc/link42/gre}")"
DRY_RUN="${LINK42_AGENT_DRY_RUN:-0}"
POLL_INTERVAL="${LINK42_POLL_INTERVAL:-5}"
HTTP_TIMEOUT="${LINK42_HTTP_TIMEOUT:-10}"
HEARTBEAT_TIMEOUT="${LINK42_HEARTBEAT_TIMEOUT:-5}"
POLL_JITTER="${LINK42_POLL_JITTER:-0.2}"
COMMAND_TIMEOUT="${LINK42_COMMAND_TIMEOUT:-5}"
LOG_LEVEL="${LINK42_LOG_LEVEL:-INFO}"

reject_dangerous_path "$WIREGUARD_DIR"
reject_dangerous_path "$GRE_DIR"
reject_symlink_path "$INSTALL_DIR"
reject_symlink_path "$BIN_PATH"
reject_symlink_path "$ENV_DIR"
reject_symlink_path "$WIREGUARD_DIR"
reject_symlink_path "$GRE_DIR"

UPGRADE_ROOT="${INPUT_LINK42_AGENT_UPGRADE_DIR:-${LINK42_AGENT_UPGRADE_DIR:-}}"
MONITOR_WORKERS="${INPUT_LINK42_LINK_MONITOR_WORKERS:-${LINK42_LINK_MONITOR_WORKERS:-8}}"
if [ -z "$UPGRADE_ROOT" ]; then
  if [ -f /etc/openwrt_release ] || { command -v uci >/dev/null 2>&1 && [ -f /etc/rc.common ]; }; then
    UPGRADE_ROOT="$INSTALL_DIR/.link42-agent-upgrade"
  else
    UPGRADE_ROOT=/var/lib/link42/agent
  fi
fi
UPGRADE_ROOT="$(normalize_install_path "$UPGRADE_ROOT")"
reject_dangerous_path "$UPGRADE_ROOT"
UPGRADE_DIR="$UPGRADE_ROOT"
if [ "$SERVICE_NAME" != link42-agent ]; then UPGRADE_DIR="$UPGRADE_ROOT/instances/$SERVICE_NAME"; fi
check_install_directory "$UPGRADE_DIR"
for target in "$INSTALL_DIR" "$BIN_PATH" "$UDP2RAW_BIN" "$MIMIC_SYSTEM_CONFIG_DIR"; do
  reject_dangerous_path "$target"
done
check_regular_target "$BIN_PATH"
check_regular_target "$ENV_DIR/load-env.sh"
check_install_directory "$INSTALL_DIR"
check_install_directory "$ENV_DIR"
check_install_directory "$(dirname "$BIN_PATH")"
check_install_directory "$WIREGUARD_DIR"
check_install_directory "$GRE_DIR"
case "$BIN_PATH" in
  "$ENV_FILE"|"$ENV_DIR/load-env.sh"|"$UDP2RAW_BIN"|"$INSTALL_DIR/src"/*)
    fail "conflicting Agent installation targets" ;;
esac
check_source_layout
validate_agent_settings

ARCH="$(uname -m)"
AGENT_INSTALL_MODE="binary"
if command -v uci >/dev/null 2>&1 && [ -f /etc/rc.common ]; then
  AGENT_FILE="link42-agent-source.tar.gz"
  AGENT_INSTALL_MODE="source"
elif is_musl_system; then
  AGENT_FILE="link42-agent-source.tar.gz"
  AGENT_INSTALL_MODE="source"
else
  case "$ARCH" in
    x86_64|amd64)
      AGENT_FILE="link42-agent-linux-x64"
      ;;
    aarch64|arm64|armv7l|armv6l)
      fail "unsupported ARM Linux without OpenWrt source-mode installer"
      ;;
    *)
      fail "unsupported architecture '$ARCH'; this installer currently supports x86_64 and OpenWrt source mode"
      ;;
  esac
fi

detect_service_backend
if [ "$SERVICE_BACKEND" = "none" ]; then
  fail "no supported service manager found; install systemd, OpenRC, or OpenWrt procd first"
fi
select_service_unit
check_file_layout
check_existing_installation

if [ "$SERVICE_BACKEND" = openwrt-procd ]; then
  for tool in ifup ifdown; do
    command -v "$tool" >/dev/null 2>&1 || fail "OpenWrt requires $tool"
  done
fi

dependency_install_failed() {
  # A failed mirror must not break an upgrade when usable dependencies exist.
  if command -v wg >/dev/null 2>&1 && wg --version >/dev/null 2>&1 &&
     { command -v curl >/dev/null 2>&1 || command -v wget >/dev/null 2>&1; } &&
     { [ -r /etc/ssl/certs/ca-certificates.crt ] || [ -r /etc/pki/tls/certs/ca-bundle.crt ]; }; then
    if [ "$AGENT_INSTALL_MODE" != source ] || source_runtime_ready; then
      log "warning: dependency installation failed; using existing system dependencies"
      return 0
    fi
  fi
  fail "dependency installation failed and required tools are missing; check package repositories and rerun"
}

source_runtime_ready() {
  python3 -I -c '
import ssl
import encodings.idna
import ast, concurrent.futures, gzip, http.client, ipaddress, json, logging, pathlib
import selectors, subprocess, sys, tarfile, urllib.request
sys.exit(0 if sys.version_info >= (3, 9) else 1)
' >/dev/null 2>&1
}

install_openwrt_packages() {
  set --
  if ! source_runtime_ready; then
    set -- "$@" python3
    python3 -I -c 'import ssl' >/dev/null 2>&1 || set -- "$@" python3-openssl
    python3 -I -c 'import encodings.idna' >/dev/null 2>&1 || set -- "$@" python3-codecs
  fi
  command -v wg >/dev/null 2>&1 || set -- "$@" wireguard-tools
  command -v curl >/dev/null 2>&1 || set -- "$@" curl
  [ -r /etc/ssl/certs/ca-certificates.crt ] || set -- "$@" ca-bundle
  if [ "$#" -eq 0 ]; then
    log "OpenWrt dependencies already present"
  elif command -v opkg >/dev/null 2>&1; then
    opkg update || log "warning: opkg update failed; trying existing package indexes"
    opkg install "$@" || dependency_install_failed
  elif command -v apk >/dev/null 2>&1; then
    apk add "$@" || dependency_install_failed
  else
    dependency_install_failed
  fi
}

install_packages() {
  if [ "${SERVICE_BACKEND:-}" = openwrt-procd ]; then
    install_openwrt_packages
    return 0
  fi
  set -- ca-certificates curl wireguard-tools
  if [ "$AGENT_INSTALL_MODE" = source ]; then set -- "$@" python3; fi
  if command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update || log "warning: apt-get update failed; trying existing package indexes"
    apt-get install -y "$@" || dependency_install_failed
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y "$@" || dependency_install_failed
  elif command -v yum >/dev/null 2>&1; then
    yum install -y "$@" || dependency_install_failed
  elif command -v apk >/dev/null 2>&1; then
    apk add --no-cache "$@" || dependency_install_failed
  else
    log "package manager not found; checking existing dependencies"
    dependency_install_failed
  fi
}

source_version() (
  cd /
  export PYTHONPATH
  if command -v timeout >/dev/null 2>&1; then
    timeout 15 python3 -s -m link42_agent.main --version
  else
    python3 -s -m link42_agent.main --version
  fi
)

download_agent() {
  mkdir -p "$INSTALL_DIR"
  (umask 022; mkdir -p "$(dirname "$BIN_PATH")")
  install_cleanup_traps
  tmp_file="$(mktemp "${TMPDIR:-/tmp}/link42-agent.XXXXXX")"
  tmp_sha="$(mktemp "${TMPDIR:-/tmp}/link42-agent.sha256.XXXXXX")"

  if [ "$AGENT_VERSION" = "latest" ]; then
    url="$RES_BASE_URL/$AGENT_FILE"
  else
    url="$RES_BASE_URL/$AGENT_VERSION/$AGENT_FILE"
  fi

  log "downloading $url"
  download_file "$url" "$tmp_file" "$MAX_AGENT_DOWNLOAD_SIZE"

  downloaded_size="$(wc -c < "$tmp_file")"
  case "$downloaded_size" in
    ''|*[!0-9]*) fail "could not determine downloaded agent size" ;;
  esac
  [ "$downloaded_size" -le "$MAX_AGENT_DOWNLOAD_SIZE" ] || fail "downloaded agent exceeds maximum size"

  sha_url="$url.sha256"
  command -v sha256sum >/dev/null 2>&1 || fail "sha256sum is required to verify the downloaded agent"
  download_file "$sha_url" "$tmp_sha" 4096 || fail "failed to download agent checksum: $sha_url"

  checksum_size="$(wc -c < "$tmp_sha")"
  case "$checksum_size" in
    ''|*[!0-9]*) fail "could not determine agent checksum size" ;;
  esac
  [ "$checksum_size" -le 4096 ] || fail "agent checksum file is too large"
  expected="$(awk 'NR == 1 {print tolower($1)}' "$tmp_sha")"
  case "$expected" in
    *[!0-9a-fA-F]*|'') fail "invalid sha256 file for downloaded agent" ;;
  esac
  [ "${#expected}" -eq 64 ] || fail "invalid sha256 file for downloaded agent"
  actual="$(sha256sum "$tmp_file" | awk '{print $1}')"
  [ "$expected" = "$actual" ] || fail "sha256 mismatch for downloaded agent"

  if [ "$AGENT_INSTALL_MODE" = "source" ]; then
    case "$INSTALL_DIR" in *:*) fail "source installation directory cannot contain a colon" ;; esac
    reject_symlink_path "$INSTALL_DIR/src"
    backup_source="$INSTALL_DIR/.src.bak"
    if [ -e "$backup_source" ] || [ -L "$backup_source" ]; then
      fail "previous source backup needs recovery: $backup_source"
    fi
    if [ -e "$INSTALL_DIR/src" ]; then
      [ -d "$INSTALL_DIR/src" ] || fail "source target is not a directory"
      check_owned_path "$INSTALL_DIR/src"
      if [ ! -f "$ENV_FILE" ] || [ ! -f "$INSTALL_DIR/src/apps/agent/link42_agent/main.py" ] ||
         [ ! -f "$INSTALL_DIR/src/packages/link42_common/version.py" ]; then
        fail "refusing to replace an unrecognized source directory"
      fi
    fi
    staged_source="$INSTALL_DIR/.src.new"
    staged_source="$(mktemp -d "$staged_source.XXXXXX")"
    source_metadata="$(python3 -I - "$tmp_file" "$staged_source" "$AGENT_VERSION" <<'PY'
from __future__ import annotations

import ast
import gzip
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import sys
import tarfile


MAX_SOURCE_MEMBERS = 10_000
MAX_SOURCE_BYTES = 64 * 1024 * 1024


class _ArchiveReader(gzip.GzipFile):
    """在 tarfile 解析 PAX 元数据前限制解压总量，兼容 Python 3.9 流式接口。"""

    def __init__(self, path: Path) -> None:
        super().__init__(filename=path, mode="rb")
        # 总量包含每个 tar 条目的头部、填充和扩展字段。
        self.remaining = MAX_SOURCE_BYTES + 16 * 1024 * 1024

    def read(self, size: int | None = -1) -> bytes:
        limit = self.remaining + 1
        chunk = super().read(limit if size is None or size < 0 else min(size, limit))
        self.remaining -= len(chunk)
        if self.remaining < 0:
            raise RuntimeError("agent source archive exceeds safety limits")
        return chunk


def _extract_members(archive_path: Path, destination: Path) -> None:
    seen_members: set[str] = set()
    total = 0
    with _ArchiveReader(archive_path) as stream, tarfile.open(fileobj=stream, mode="r|") as archive:
        for count, member in enumerate(archive, start=1):
            total += member.size
            if member.size < 0 or count > MAX_SOURCE_MEMBERS or total > MAX_SOURCE_BYTES:
                raise RuntimeError("agent source archive exceeds safety limits")
            path = PurePosixPath(member.name)
            if (
                path.is_absolute()
                or ".." in path.parts
                or not path.parts
                or len(path.parts) > 32
                or len(member.name) > 512
                or "\\" in member.name
                or not member.name.isprintable()
                or member.sparse is not None
                or (member.isdir() and member.size != 0)
                or member.issym()
                or member.islnk()
                or not (member.isdir() or member.isfile())
            ):
                raise RuntimeError(f"unsafe agent source archive member: {member.name}")
            normalized_name = "/".join(path.parts)
            if normalized_name in seen_members:
                raise RuntimeError(f"duplicate agent source archive member: {member.name}")
            seen_members.add(normalized_name)
            target = destination.joinpath(*path.parts)
            target.resolve().relative_to(destination)
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            source = archive.extractfile(member)
            if source is None:
                raise ValueError("cannot read archive member")
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
            with source, os.fdopen(os.open(target, flags, 0o600), "wb") as output:
                shutil.copyfileobj(source, output)
                if output.tell() != member.size:
                    raise ValueError("partial archive member")
        # Consume the gzip footer as well so a truncated trailer cannot pass.
        while stream.read(65536):
            pass


def release_version(destination, requested):
    main = destination / "apps/agent/link42_agent/main.py"
    version_file = destination / "packages/link42_common/version.py"
    if not main.is_file() or not version_file.is_file() or version_file.stat().st_size > 65536:
        raise ValueError("invalid source structure")
    module = ast.parse(version_file.read_text(encoding="utf-8"))
    assignments = [
        node for node in module.body
        if isinstance(node, ast.Assign)
        and any(isinstance(name, ast.Name) and name.id == "AGENT_VERSION" for name in node.targets)
    ]
    if len(assignments) != 1 or not isinstance(assignments[0].value, ast.Constant):
        raise ValueError("missing version metadata")
    version = assignments[0].value.value
    if not isinstance(version, str) or len(version) > 32 or not re.fullmatch(
        r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.+-]+)?", version
    ):
        raise ValueError("invalid source version")
    if requested != "latest" and version != requested:
        raise ValueError("source version mismatch")
    return version


try:
    destination = Path(sys.argv[2]).resolve(strict=True)
    current = destination.parent / "src"
    if current.is_mount() or (current.exists() and current.stat().st_dev != destination.stat().st_dev):
        raise ValueError("source must support atomic renames in the installation directory")
    _extract_members(Path(sys.argv[1]), destination)
    print(release_version(destination, sys.argv[3]))
except (OSError, EOFError, SyntaxError, ValueError, RuntimeError, tarfile.TarError):
    raise SystemExit("invalid or unsafe Agent source archive") from None
PY
)" || fail "unsafe agent source archive or version mismatch"
    staged_version="$(PYTHONPATH="$staged_source/apps/agent:$staged_source/packages" source_version)" ||
      fail "downloaded Agent source failed its version check"
    [ "$staged_version" = "$source_metadata" ] || fail "downloaded agent source version mismatch"
    source_env_file="$(shell_quote "$ENV_FILE")"
    source_env_loader="$(shell_quote "$ENV_DIR/load-env.sh")"
    source_pythonpath="$(shell_quote "$INSTALL_DIR/src/apps/agent:$INSTALL_DIR/src/packages")"
    staged_bin="$(mktemp "$(dirname "$BIN_PATH")/.link42-agent.XXXXXX")"
    cat > "$staged_bin" <<EOF
#!/bin/sh
set -eu
umask 077
if [ "\${1:-}" != --version ] && [ "\${1:-}" != version ] && [ -f $source_env_file ]; then
  . $source_env_loader
  load_env_file $source_env_file
fi
cd /
export PYTHONPATH=$source_pythonpath
exec python3 -s -m link42_agent.main "\$@"
EOF
    chmod 0755 "$staged_bin"
    begin_install_transaction
    stop_existing_service
    if [ -d "$INSTALL_DIR/src" ]; then
      mv "$INSTALL_DIR/src" "$backup_source"
    fi
    SOURCE_ACTIVATED=1
    mv "$staged_source" "$INSTALL_DIR/src" || fail "failed to activate downloaded agent source"
    staged_source=""
    mv -f "$staged_bin" "$BIN_PATH"
  else
    staged_bin="$(mktemp "$(dirname "$BIN_PATH")/.link42-agent.XXXXXX")"
    install -m 0755 "$tmp_file" "$staged_bin"
    if command -v timeout >/dev/null 2>&1; then
      staged_version="$(timeout 15 "$staged_bin" --version)" || fail "downloaded Agent failed its version check"
    else
      staged_version="$("$staged_bin" --version)" || fail "downloaded Agent failed its version check"
    fi
    valid_agent_version "$staged_version" || fail "invalid downloaded Agent version"
    if [ "$AGENT_VERSION" != latest ] && [ "$staged_version" != "$AGENT_VERSION" ]; then
      fail "downloaded agent version mismatch"
    fi
    begin_install_transaction
    stop_existing_service
    mv -f "$staged_bin" "$BIN_PATH"
  fi
  rm -f "$tmp_file" "$tmp_sha"
}

rollback_source_install() {
  if [ "$SOURCE_ACTIVATED" = 1 ]; then
    rm -rf "$INSTALL_DIR/src" || return 1
  fi
  # A signal may arrive after moving the old tree but before setting the flag.
  if [ -n "$backup_source" ] && [ -d "$backup_source" ]; then
    mv "$backup_source" "$INSTALL_DIR/src" || return 1
  fi
  SOURCE_ACTIVATED=0
}

write_env_loader() {
  write_atomic "$ENV_DIR/load-env.sh" 0600 <<'LINK42_ENV_LOADER'
fail() { printf '%s\n' "$*" >&2; exit 1; }
load_env_file() {
  # Treat agent.env as data. Only restore known keys; never evaluate shell code.
  [ -f "$1" ] || return 0
  [ ! -L "$1" ] || fail "environment file must not be a symbolic link"
  while IFS= read -r env_line || [ -n "$env_line" ]; do
    case "$env_line" in 'export '*) env_line="${env_line#export }" ;; esac
    case "$env_line" in *=*) ;; *) continue ;; esac
    env_key="${env_line%%=*}"
    case "$env_key" in
      LINK42_SERVER_URL|LINK42_NODE_ID|LINK42_AGENT_TOKEN|LINK42_WIREGUARD_DIR|LINK42_GRE_DIR|LINK42_AGENT_DRY_RUN|LINK42_POLL_INTERVAL|LINK42_HTTP_TIMEOUT|LINK42_HEARTBEAT_TIMEOUT|LINK42_POLL_JITTER|LINK42_COMMAND_TIMEOUT|LINK42_LOG_LEVEL|LINK42_INSTALL_DIR|LINK42_AGENT_BIN|LINK42_ENV_DIR|LINK42_UDP2RAW_BIN|LINK42_MIMIC_SYSTEM_CONFIG_DIR|LINK42_AGENT_UPGRADE_DIR|LINK42_LINK_MONITOR_WORKERS|LINK42_AGENT_SERVICE_NAME|LINK42_UDP2RAW_CONFIG_DIR|LINK42_MIMIC_CONFIG_DIR) ;;
      *) continue ;;
    esac
    env_value="${env_line#*=}"
    case "$env_value" in
      \'*\')
        env_value="${env_value#\'}"; env_value="${env_value%\'}"
        env_value="$(printf '%s' "$env_value" | sed "s/'\\\\''/'/g")"
        ;;
      \"*\")
        env_value="${env_value#\"}"; env_value="${env_value%\"}"
        env_value="$(printf '%s' "$env_value" | sed 's/\\\([\\"$`]\)/\1/g')"
        ;;
    esac
    export "$env_key=$env_value"
  done < "$1"
  unset env_line env_value
}
LINK42_ENV_LOADER
}

write_env_file() {
  mkdir -p "$ENV_DIR" "$WIREGUARD_DIR"
  prepare_write "$ENV_FILE"
  {
    printf 'LINK42_SERVER_URL=%s\n' "$(shell_quote "$LINK42_SERVER_URL")"
    printf 'LINK42_NODE_ID=%s\n' "$(shell_quote "$LINK42_NODE_ID")"
    printf 'LINK42_WIREGUARD_DIR=%s\n' "$(shell_quote "$WIREGUARD_DIR")"
    printf 'LINK42_GRE_DIR=%s\n' "$(shell_quote "$GRE_DIR")"
    printf 'LINK42_AGENT_DRY_RUN=%s\n' "$(shell_quote "$DRY_RUN")"
    printf 'LINK42_POLL_INTERVAL=%s\n' "$(shell_quote "$POLL_INTERVAL")"
    printf 'LINK42_HTTP_TIMEOUT=%s\n' "$(shell_quote "$HTTP_TIMEOUT")"
    printf 'LINK42_HEARTBEAT_TIMEOUT=%s\n' "$(shell_quote "$HEARTBEAT_TIMEOUT")"
    printf 'LINK42_POLL_JITTER=%s\n' "$(shell_quote "$POLL_JITTER")"
    printf 'LINK42_COMMAND_TIMEOUT=%s\n' "$(shell_quote "$COMMAND_TIMEOUT")"
    printf 'LINK42_LOG_LEVEL=%s\n' "$(shell_quote "$LOG_LEVEL")"
    printf 'LINK42_INSTALL_DIR=%s\n' "$(shell_quote "$INSTALL_DIR")"
    printf 'LINK42_AGENT_BIN=%s\n' "$(shell_quote "$BIN_PATH")"
    printf 'LINK42_ENV_DIR=%s\n' "$(shell_quote "$ENV_DIR")"
    printf 'LINK42_UDP2RAW_BIN=%s\n' "$(shell_quote "$UDP2RAW_BIN")"
    printf 'LINK42_MIMIC_SYSTEM_CONFIG_DIR=%s\n' "$(shell_quote "$MIMIC_SYSTEM_CONFIG_DIR")"
    printf 'LINK42_AGENT_SERVICE_NAME=%s\n' "$(shell_quote "$SERVICE_NAME")"
    printf 'LINK42_UDP2RAW_CONFIG_DIR=%s\n' "$(shell_quote "$UDP2RAW_CONFIG_DIR")"
    printf 'LINK42_MIMIC_CONFIG_DIR=%s\n' "$(shell_quote "$MIMIC_CONFIG_DIR")"
    printf 'LINK42_LINK_MONITOR_WORKERS=%s\n' "$(shell_quote "$MONITOR_WORKERS")"
    if [ -n "$UPGRADE_ROOT" ]; then
      printf 'LINK42_AGENT_UPGRADE_DIR=%s\n' "$(shell_quote "$UPGRADE_ROOT")"
    fi
    printf 'LINK42_AGENT_TOKEN=%s\n' "$(shell_quote "$LINK42_AGENT_TOKEN")"
  } > "$staged_write"
  commit_write "$ENV_FILE" 0600
  write_env_loader
}

stop_existing_service() {
  # A rejected stop precedes every file mutation. Do not retry it, disable
  # the old service or start a second copy from the EXIT rollback hook.
  case "$SERVICE_BACKEND" in
    systemd)
      if [ -f "$SERVICE_UNIT_PATH" ] || systemctl is-active --quiet "$SERVICE_NAME.service"; then
        systemctl stop "$SERVICE_NAME.service" || { INSTALL_MUTATED=0; return 1; }
      fi
      ;;
    openrc)
      if rc-service "$SERVICE_NAME" status >/dev/null 2>&1; then
        rc-service "$SERVICE_NAME" stop || { INSTALL_MUTATED=0; return 1; }
      fi
      ;;
    openwrt-procd)
      if [ -x "$SERVICE_UNIT_PATH" ] && "$SERVICE_UNIT_PATH" status >/dev/null 2>&1; then
        "$SERVICE_UNIT_PATH" stop || { INSTALL_MUTATED=0; return 1; }
      fi
      ;;
  esac
  return 0
}

install_systemd_service() {
  systemd_env_file="$(systemd_env_file_path "$ENV_FILE")"
  systemd_bin_path="$(systemd_exec_quote "$BIN_PATH")"
  write_atomic "/etc/systemd/system/$SERVICE_NAME.service" 0644 <<EOF
[Unit]
Description=Link42 Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
UMask=0077
EnvironmentFile=$systemd_env_file
ExecStart=$systemd_bin_path
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now "$SERVICE_NAME.service"
  if ! wait_service_ready systemctl is-active --quiet "$SERVICE_NAME.service"; then
    fail "$SERVICE_NAME did not become healthy after installation; inspect journalctl -u $SERVICE_NAME.service"
  fi
}

install_openrc_service() {
  service_bin_path="$(shell_quote "$BIN_PATH")"
  service_env_file="$(shell_quote "$ENV_FILE")"
  service_env_loader="$(shell_quote "$ENV_DIR/load-env.sh")"
  write_atomic "/etc/init.d/$SERVICE_NAME" 0755 <<EOF
#!/sbin/openrc-run
name="Link42 Agent"
description="Link42 Agent"
AGENT_ENV_FILE=$service_env_file
command=$service_bin_path
command_background="yes"
pidfile="/run/$SERVICE_NAME.pid"
output_log="/var/log/$SERVICE_NAME.log"
error_log="/var/log/$SERVICE_NAME.err"

depend() {
  need net
  after firewall
}

start_pre() {
  checkpath -d -m 0755 /run
  umask 077
  [ -f "\$AGENT_ENV_FILE" ] || return 1
  . $service_env_loader
  load_env_file "\$AGENT_ENV_FILE"
}
EOF
  rc-update add "$SERVICE_NAME" default
  rc-service "$SERVICE_NAME" restart
  wait_service_ready rc-service "$SERVICE_NAME" status || fail "$SERVICE_NAME did not become healthy after installation"
}

install_openwrt_service() {
  service_bin_path="$(shell_quote "$BIN_PATH")"
  service_env_file="$(shell_quote "$ENV_FILE")"
  service_controller="$(shell_quote "$LINK42_SERVER_URL")"
  write_atomic "/etc/init.d/$SERVICE_NAME" 0755 <<EOF
#!/bin/sh /etc/rc.common

START=95
STOP=10
USE_PROCD=1
AGENT_ENV_FILE=$service_env_file

start_service() {
  [ -f "\$AGENT_ENV_FILE" ] || return 1
  procd_open_instance
  # The source launcher loads the private token. Keep it out of ubus state.
  procd_set_param env LINK42_SERVER_URL=$service_controller
  procd_set_param file "\$AGENT_ENV_FILE"
  procd_set_param command $service_bin_path
  procd_set_param respawn 10 5 5
  procd_set_param stdout 1
  procd_set_param stderr 1
  procd_close_instance
}

stop_service() {
  return 0
}

reload_service() {
  stop && start
}

status_service() {
  if service_running; then
    echo "running"
    return 0
  fi
  echo "inactive"
  return 3
}
EOF
  "/etc/init.d/$SERVICE_NAME" enable
  if "/etc/init.d/$SERVICE_NAME" status >/dev/null 2>&1; then
    service_action=restart
  else
    service_action=start
  fi
  if ! "/etc/init.d/$SERVICE_NAME" "$service_action"; then
    fail "failed to restart $SERVICE_NAME after installation"
  fi
  if ! wait_service_ready "/etc/init.d/$SERVICE_NAME" status; then
    fail "$SERVICE_NAME did not become healthy after installation"
  fi
}

log "installing dependencies"
acquire_install_lock
(umask 022; install_packages)
if [ "$AGENT_INSTALL_MODE" = source ] && ! source_runtime_ready; then
  fail "source deployment requires Python 3.9+ with SSL, IDNA and the standard library"
fi

if ! command -v wg >/dev/null 2>&1; then
  fail "wg is not installed; install wireguard-tools and rerun this script"
fi

if ! command -v wg-quick >/dev/null 2>&1; then
  if ! command -v uci >/dev/null 2>&1; then
    log "wg-quick not found; this host must use a supported non-wg-quick backend such as OpenWrt UCI"
  fi
fi

download_agent
write_env_file
write_atomic "$INSTALL_DIR/.link42-agent-owner" 0600 <<EOF
$SERVICE_NAME
EOF

if [ "$SERVICE_BACKEND" = "systemd" ]; then
  install_systemd_service
elif [ "$SERVICE_BACKEND" = "openrc" ]; then
  install_openrc_service
else
  install_openwrt_service
fi

if command -v timeout >/dev/null 2>&1; then
  installed_version="$(timeout 15 "$BIN_PATH" --version)" || fail "installed Agent failed its version check"
else
  installed_version="$("$BIN_PATH" --version)" || fail "installed Agent failed its version check"
fi
[ "$installed_version" = "$staged_version" ] || fail "installed agent version mismatch"
INSTALL_COMMITTED=1
if [ -n "$backup_source" ] && [ -d "$backup_source" ]; then
  rm -rf "$backup_source"
fi

log "installed $SERVICE_NAME using $SERVICE_BACKEND"
log "installer URL: $SCRIPT_URL"
log "binary: $BIN_PATH"
log "config: $ENV_FILE"
log "version: $installed_version"
