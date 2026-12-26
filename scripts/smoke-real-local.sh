#!/usr/bin/env bash
set +x +a
set -euf -o pipefail
umask 077

# 在一次性 Linux 实验机内验证主控、两个 Agent 和两条专用 WireGuard 接口。
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=scripts/real-e2e/lab.sh
source "$ROOT_DIR/scripts/real-e2e/lab.sh"
# shellcheck source=scripts/real-e2e/cleanup.sh
source "$LAB_DIR/cleanup.sh"

HOST="${LINK42_SMOKE_HOST:-127.0.0.1}"
PORT="${LINK42_SMOKE_PORT:-18042}"
BASE_URL="http://$HOST:$PORT"
if [[ "$HOST" == *:* ]]; then BASE_URL="http://[$HOST]:$PORT"; fi
RUN_DIR="${LINK42_SMOKE_RUN_DIR:-/tmp/link42-real-smoke}"
DB_PATH="${LINK42_SMOKE_DB:-$RUN_DIR/link42.db}"
RUN_MARKER="$RUN_DIR/.link42-real-smoke"
WG_DIR="${LINK42_SMOKE_WG_DIR:-/etc/wireguard}"
IFACE_A="${LINK42_SMOKE_IFACE_A:-l42smokea}"
IFACE_B="${LINK42_SMOKE_IFACE_B:-l42smokeb}"
NODE_A_ENDPOINT="${LINK42_SMOKE_NODE_A_ENDPOINT:-127.0.10.1}"
NODE_B_ENDPOINT="${LINK42_SMOKE_NODE_B_ENDPOINT:-127.0.10.2}"
PORT_A="${LINK42_SMOKE_PORT_A:-51881}"
PORT_B="${LINK42_SMOKE_PORT_B:-51882}"
ADDR_A="${LINK42_SMOKE_ADDR_A:-10.42.10.1/32}"
ADDR_B="${LINK42_SMOKE_ADDR_B:-10.42.10.2/32}"
INTERFACES_RESERVED=0

validate_iface_name() {
  [[ "$1" =~ ^l42smoke[A-Za-z0-9_-]{0,7}$ ]] || fail "invalid smoke interface name"
}

validate_smoke_lab() {
  require_lab
  [[ "$(id -u)" == 0 ]] || fail "local smoke requires root in an isolated lab"
  require curl
  require wg
  require wg-quick
  require ip
  require ping
  require systemctl
  validate_iface_name "$IFACE_A"
  validate_iface_name "$IFACE_B"
  [[ "$IFACE_A" != "$IFACE_B" ]] || fail "smoke interfaces must be distinct"
  [[ "$WG_DIR" == /* && "$WG_DIR" != / && "$WG_DIR" == "$(realpath -m -- "$WG_DIR")" ]] ||
    fail "expected an absolute WireGuard directory without symlinks"
  "$PYTHON_BIN" - "$HOST" "$NODE_A_ENDPOINT" "$NODE_B_ENDPOINT" "$ADDR_A" "$ADDR_B" "$PORT_A" "$PORT_B" <<'PY'
from ipaddress import ip_address, ip_interface
import sys

try:
    loopback = [ip_address(value) for value in sys.argv[1:4]]
    addresses = [ip_interface(value) for value in sys.argv[4:6]]
    ports = [int(value) for value in sys.argv[6:8]]
except ValueError:
    raise SystemExit("invalid smoke address or port")
if any(not addr.is_loopback or "%" in str(addr) for addr in loopback):
    raise SystemExit("smoke controller and endpoints must use loopback addresses")
if any(not addr.ip.is_private or addr.ip.is_unspecified or addr.ip.is_multicast or
       addr.ip.is_loopback or addr.ip.is_link_local or addr.ip.is_reserved or
       addr.network.num_addresses != 1 or "%" in str(addr) for addr in addresses):
    raise SystemExit("use individual private smoke addresses with /32 or /128 prefixes")
if addresses[0] == addresses[1] or ports[0] == ports[1] or not all(1 <= port <= 65535 for port in ports):
    raise SystemExit("use separate tunnel addresses and valid, distinct UDP ports")
PY
}

cleanup_interface() {
  validate_iface_name "$1"
  lab_clean_wg "$1" "$WG_DIR"
}

cleanup() {
  local result="$?" failed=0
  lab_owned_run || fail "refusing to clean an unowned smoke run"
  stop_recorded_pid "$RUN_DIR/agent-a.pid" agent-a || failed=1
  stop_recorded_pid "$RUN_DIR/agent-b.pid" agent-b || failed=1
  stop_recorded_pid "$RUN_DIR/controller.pid" controller || failed=1
  ((failed == 0)) || fail "smoke process cleanup incomplete, preserving run directory"
  if ((INTERFACES_RESERVED)); then
    cleanup_interface "$IFACE_A" || failed=1
    cleanup_interface "$IFACE_B" || failed=1
  fi
  ((failed == 0)) || fail "smoke interface cleanup incomplete, preserving run directory"
  remove_lab_files || fail "smoke file cleanup incomplete"
  return "$result"
}

wait_for_task_type() {
  local task_type="$1" expected_count="$2" count attempt
  for ((attempt=0; attempt<120; attempt++)); do
    count="$("$PYTHON_BIN" - "$DB_PATH" "$task_type" <<'PY'
from pathlib import Path
import sqlite3
import sys

conn = sqlite3.connect(Path(sys.argv[1]).as_uri() + "?mode=ro", uri=True)
print(conn.execute(
    "select count(*) from agent_tasks where type = ? and status = 'succeeded'",
    (sys.argv[2],),
).fetchone()[0])
PY
)"
    if [[ "$count" -ge "$expected_count" ]]; then return 0; fi
    sleep 0.5
  done
  fail "timed out waiting for $expected_count succeeded $task_type tasks"
}

# 私钥与预共享密钥走标准输入，不出现在 Python 或 curl 的参数中。
config_json() {
  "$PYTHON_BIN" -c 'import json,sys
print(json.dumps({
    "name": sys.argv[1], "tunnel_ips": [sys.argv[2]], "listen_port": int(sys.argv[3]),
    "private_key": sys.stdin.read(), "mtu": 1420, "table_name": None,
}))' "$1" "$2" "$3"
}

peer_json() {
  "$PYTHON_BIN" -c 'import json,sys
print(json.dumps({
    "name": sys.argv[1], "public_key": sys.argv[2], "preshared_key": sys.stdin.read(),
    "endpoint_host": sys.argv[3], "endpoint_port": int(sys.argv[4]),
    "allowed_ips": [sys.argv[5]], "persistent_keepalive": 1,
}))' "$1" "$2" "$3" "$4" "$5"
}

create_config_pair() {
  local private_a public_a private_b public_b psk payload
  private_a="$(wg genkey)"
  public_a="$(printf '%s' "$private_a" | wg pubkey)"
  private_b="$(wg genkey)"
  public_b="$(printf '%s' "$private_b" | wg pubkey)"
  psk="$(wg genpsk)"

  payload="$(printf '%s' "$private_a" | config_json "$IFACE_A" "$ADDR_A" "$PORT_A")"
  IFACE_A_ID="$(api POST "/api/nodes/$NODE_A_ID/wireguard/configs" "$payload" | json_get id)"
  payload="$(printf '%s' "$private_b" | config_json "$IFACE_B" "$ADDR_B" "$PORT_B")"
  IFACE_B_ID="$(api POST "/api/nodes/$NODE_B_ID/wireguard/configs" "$payload" | json_get id)"

  payload="$(printf '%s' "$psk" | peer_json node-b "$public_b" "$NODE_B_ENDPOINT" "$PORT_B" "$ADDR_B")"
  api PUT "/api/wireguard/configs/$IFACE_A_ID/peer" "$payload" >/dev/null
  payload="$(printf '%s' "$psk" | peer_json node-a "$public_a" "$NODE_A_ENDPOINT" "$PORT_A" "$ADDR_A")"
  api PUT "/api/wireguard/configs/$IFACE_B_ID/peer" "$payload" >/dev/null
}

confirm_plan() {
  local plan_id
  plan_id="$(api POST "/api/wireguard/configs/$1/plan-apply" | json_get id)"
  api POST "/api/change-plans/$plan_id/confirm" >/dev/null
}

start_smoke_agent() {
  local role="$1" node_id="$2" token="$3"
  LINK42_LAB_PROCESS="$RUN_ID:$role" \
    LINK42_SERVER_URL="$BASE_URL" LINK42_NODE_ID="$node_id" LINK42_AGENT_TOKEN="$token" \
    PYTHONPATH="$ROOT_DIR/apps/agent:$ROOT_DIR/packages" \
    LINK42_WIREGUARD_DIR="$WG_DIR" LINK42_AGENT_DRY_RUN=0 LINK42_POLL_INTERVAL=5 \
    "$PYTHON_BIN" -m link42_agent.main > "$RUN_DIR/$role.log" 2>&1 &
  printf '%s\n' "$!" > "$RUN_DIR/$role.pid"
}

main() {
  lab_arguments "$@"
  validate_smoke_lab
  create_lab_run
  trap cleanup EXIT
  start_controller
  wait_for_api
  lab_login
  local node_a node_b token_a token_b
  node_a="$(api POST /api/nodes "$(node_json smoke-node-a "$NODE_A_ENDPOINT")")"
  node_b="$(api POST /api/nodes "$(node_json smoke-node-b "$NODE_B_ENDPOINT")")"
  NODE_A_ID="$(printf '%s' "$node_a" | json_get node.id)"
  NODE_B_ID="$(printf '%s' "$node_b" | json_get node.id)"
  token_a="$(printf '%s' "$node_a" | json_get agent_token)"
  token_b="$(printf '%s' "$node_b" | json_get agent_token)"

  lab_unused_wg "$IFACE_A" "$WG_DIR"
  lab_unused_wg "$IFACE_B" "$WG_DIR"
  start_smoke_agent agent-a "$NODE_A_ID" "$token_a"
  start_smoke_agent agent-b "$NODE_B_ID" "$token_b"
  wait_for_nodes_online
  create_config_pair
  INTERFACES_RESERVED=1
  confirm_plan "$IFACE_A_ID"
  confirm_plan "$IFACE_B_ID"
  wait_for_task_type wireguard.apply_config 2

  ping -c 1 -W 2 "${ADDR_A%%/*}" >/dev/null
  ping -c 1 -W 2 "${ADDR_B%%/*}" >/dev/null

  api POST "/api/wireguard/configs/$IFACE_A_ID/stop" >/dev/null
  api POST "/api/wireguard/configs/$IFACE_B_ID/stop" >/dev/null
  wait_for_task_type wireguard.stop_interface 2
  api DELETE "/api/wireguard/configs/$IFACE_A_ID" >/dev/null
  api DELETE "/api/wireguard/configs/$IFACE_B_ID" >/dev/null
  wait_for_task_type wireguard.delete_config 2

  trap - EXIT
  cleanup
  echo "real local smoke test passed: nodes=$NODE_A_ID,$NODE_B_ID interfaces=$IFACE_A,$IFACE_B"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
