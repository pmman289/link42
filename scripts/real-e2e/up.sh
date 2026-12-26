#!/usr/bin/env bash
set +x +a
set -euf -o pipefail
umask 077

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=scripts/real-e2e/lab.sh
source "$ROOT_DIR/scripts/real-e2e/lab.sh"
# shellcheck source=scripts/real-e2e/cleanup.sh
source "$LAB_DIR/cleanup.sh"
configure_real_lab

LOCAL_AGENT_URL="${LINK42_REAL_LOCAL_AGENT_URL:-$BASE_URL}"
REMOTE_AGENT_URL="${LINK42_REAL_REMOTE_AGENT_URL:-}"
LOCAL_NODE_NAME="${LINK42_REAL_LOCAL_NODE_NAME:-real-local}"
REMOTE_NODE_NAME="${LINK42_REAL_REMOTE_NODE_NAME:-real-remote}"
LOCAL_ENDPOINT="${LINK42_REAL_LOCAL_ENDPOINT:-}"
REMOTE_ENDPOINT="${LINK42_REAL_REMOTE_ENDPOINT:-}"
POLL_INTERVAL="${LINK42_REAL_POLL_INTERVAL:-5}"

validate_topology() {
  [[ "$LOCAL_ENDPOINT" =~ ^[A-Za-z0-9:_.-]+$ ]] || fail "set LINK42_REAL_LOCAL_ENDPOINT"
  [[ "$REMOTE_ENDPOINT" =~ ^[A-Za-z0-9:_.-]+$ ]] || fail "set LINK42_REAL_REMOTE_ENDPOINT"
  [[ "$POLL_INTERVAL" =~ ^[1-9][0-9]{0,3}$ && "$POLL_INTERVAL" -le 3600 ]] || fail "invalid poll interval"
  [[ -n "$REMOTE_AGENT_URL" ]] || fail "set LINK42_REAL_REMOTE_AGENT_URL"
  printf '%s\0%s' "$LOCAL_AGENT_URL" "$REMOTE_AGENT_URL" | "$PYTHON_BIN" -c 'from ipaddress import ip_address
from urllib.parse import urlsplit
import sys

try:
    if ip_address(sys.argv[1]).is_multicast:
        raise ValueError
    for value in sys.stdin.read().split("\0"):
        url = urlsplit(value)
        if (url.scheme not in {"http", "https"} or not url.hostname or url.username is not None or
                url.password is not None or url.path not in {"", "/"} or url.port == 0 or
                url.netloc.endswith(":") or any(ch in value for ch in "?#\\") or
                any(ord(ch) < 33 or ord(ch) == 127 for ch in value)):
            raise ValueError
except ValueError:
    raise SystemExit("use a numeric bind address and HTTP(S) controller origins without credentials")' "$HOST"
}

# 凭据只经 SSH 标准输入传输。启动脚本在私有目录中创建，读完凭据即删除。
remote_agent_script() {
  local agent_dir="$1" agent_token="$2"
  printf '%s\n' '#!/bin/sh' 'set +x' 'set -eu' 'umask 077'
  printf 'cd %s\nexport PYTHONPATH=%s\nexport LINK42_SERVER_URL=%s\nexport LINK42_NODE_ID=%s\nexport LINK42_AGENT_TOKEN=%s\nexport LINK42_POLL_INTERVAL=%s\nexport LINK42_LAB_PROCESS=%s\n' \
    "$(shell_quote "$agent_dir")" "$(shell_quote 'apps/agent:packages')" \
    "$(shell_quote "$REMOTE_AGENT_URL")" "$(shell_quote "$REMOTE_NODE_ID")" \
    "$(shell_quote "$agent_token")" "$(shell_quote "$POLL_INTERVAL")" \
    "$(shell_quote "${RUN_ID:-}:remote-agent")"
  printf '%s\n' 'rm -f -- ./start-agent.sh' 'exec python3 -m link42_agent.main'
}

# 保留常用 state.env 字段。status 和 down 不执行文件内容。
write_state() {
  local state
  state="$(mktemp "$RUN_DIR/.state.XXXXXXXX")"
  {
    printf 'LINK42_REAL_RUN_DIR=%s\n' "$(shell_quote "$RUN_DIR")"
    printf 'LINK42_REAL_DB=%s\n' "$(shell_quote "$DB_PATH")"
    printf 'LINK42_REAL_PORT=%s\n' "$(shell_quote "$PORT")"
    printf 'LINK42_REAL_BASE_URL=%s\n' "$(shell_quote "$BASE_URL")"
    printf 'LINK42_REAL_WEB_TOKEN=%s\n' "$(shell_quote "$WEB_TOKEN")"
    printf 'LINK42_REAL_LOCAL_NODE_ID=%s\n' "$(shell_quote "$LOCAL_NODE_ID")"
    printf 'LINK42_REAL_REMOTE_NODE_ID=%s\n' "$(shell_quote "$REMOTE_NODE_ID")"
    printf 'LINK42_REAL_LOCAL_AGENT_PID=%s\n' "$(shell_quote "$LOCAL_AGENT_PID")"
    printf 'LINK42_REAL_REMOTE_AGENT_PID=%s\n' "$(shell_quote "$REMOTE_AGENT_PID")"
    printf 'LINK42_REAL_REMOTE_SSH=%s\n' "$(shell_quote "$REMOTE_SSH")"
  } > "$state"
  mv -T -- "$state" "$RUN_DIR/state.env"
}

remote_setup_script() {
  remote_guard
  printf 'lab_unused_interfaces %s %s\n' "$(shell_quote "$REMOTE_WG_IFACES")" "$(shell_quote "$REMOTE_MIMIC_IFACES")"
  cat <<'SH'
[ "$(realpath -m -- "$RUN_DIR")" = "$RUN_DIR" ]
mkdir -m 0700 -- "$RUN_DIR"
lab_private_dir "$RUN_DIR"
printf "%s\n" "$RUN_ID" > "$RUN_MARKER"
mkdir -m 0700 -- "$RUN_DIR/remote-agent"
cat > "$RUN_DIR/remote-agent/agent-src.tar.gz"
SH
}

start_remote_agent() {
  local guard launch agent_dir="$RUN_DIR/remote-agent"
  # 仅传送受版本管理的 Python 源文件，排除临时配置、日志与本地密钥。
  git -C "$ROOT_DIR" ls-files -z -- 'apps/agent/*.py' 'packages/*.py' |
    tar -C "$ROOT_DIR" -czf "$RUN_DIR/agent-src.tar.gz" --no-recursion --null -T -
  lab_ssh "$(remote_setup_script)" < "$RUN_DIR/agent-src.tar.gz"
  printf '%s\n' "$RUN_ID" > "$RUN_DIR/remote-created"

  guard="$(remote_guard)"
  guard+=$'\nlab_owned_run\nlab_private_dir "$RUN_DIR/remote-agent"\ncd "$RUN_DIR/remote-agent"\n'
  lab_ssh "${guard}tar -xzf agent-src.tar.gz" < /dev/null
  remote_agent_script "$agent_dir" "$1" |
    lab_ssh "${guard}cat > start-agent.sh && chmod 700 start-agent.sh"
  launch="$(cat <<'SH'
nohup ./start-agent.sh > "$RUN_DIR/remote-agent.log" 2>&1 < /dev/null &
printf "%s\n" "$!" > "$RUN_DIR/remote-agent.pid"
cat "$RUN_DIR/remote-agent.pid"
SH
)"
  REMOTE_AGENT_PID="$(lab_ssh "$guard$launch" < /dev/null)"
  lab_valid_pid "$REMOTE_AGENT_PID" || fail "remote agent did not publish a valid process ID"
}

failed_start() {
  local result="$?"
  if [[ "$result" != 0 ]]; then
    echo "[link42-lab] startup failed, preserving private logs. Run down.sh with the same configuration." >&2
    stop_recorded_pid "$RUN_DIR/local-agent.pid" local-agent || echo "local agent cleanup incomplete" >&2
    stop_recorded_pid "$RUN_DIR/controller.pid" controller || echo "controller cleanup incomplete" >&2
  fi
  return "$result"
}

main() {
  lab_arguments "$@"
  validate_real_lab
  require curl
  require ssh
  require tar
  require git
  require mktemp
  validate_topology
  lab_unused_interfaces "$LOCAL_WG_IFACES" "$LOCAL_MIMIC_IFACES"
  create_lab_run
  lab_targets > "$RUN_DIR/targets"
  trap failed_start EXIT
  start_controller
  wait_for_api
  lab_login

  local local_node remote_node local_token remote_token
  local_node="$(api POST /api/nodes "$(node_json "$LOCAL_NODE_NAME" "$LOCAL_ENDPOINT")")"
  remote_node="$(api POST /api/nodes "$(node_json "$REMOTE_NODE_NAME" "$REMOTE_ENDPOINT")")"
  LOCAL_NODE_ID="$(printf '%s' "$local_node" | json_get node.id)"
  REMOTE_NODE_ID="$(printf '%s' "$remote_node" | json_get node.id)"
  local_token="$(printf '%s' "$local_node" | json_get agent_token)"
  remote_token="$(printf '%s' "$remote_node" | json_get agent_token)"

  LINK42_LAB_PROCESS="$RUN_ID:local-agent" \
    PYTHONPATH="$ROOT_DIR/apps/agent:$ROOT_DIR/packages" \
    LINK42_SERVER_URL="$LOCAL_AGENT_URL" LINK42_NODE_ID="$LOCAL_NODE_ID" \
    LINK42_AGENT_TOKEN="$local_token" LINK42_POLL_INTERVAL="$POLL_INTERVAL" \
    "$PYTHON_BIN" -m link42_agent.main > "$RUN_DIR/local-agent.log" 2>&1 &
  LOCAL_AGENT_PID="$!"
  printf '%s\n' "$LOCAL_AGENT_PID" > "$RUN_DIR/local-agent.pid"
  start_remote_agent "$remote_token"
  write_state
  wait_for_nodes_online
  trap - EXIT

  echo "[link42-real-e2e] ready"
  echo "  controller: $BASE_URL"
  echo "  run dir:    $RUN_DIR"
  echo "  nodes:      local=$LOCAL_NODE_ID remote=$REMOTE_NODE_ID"
  echo "  state:      $RUN_DIR/state.env"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
