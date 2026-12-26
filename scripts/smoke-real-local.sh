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
PROBE_NS_CREATED=0
PROBE_IFACE_MOVED=0
PROBE_SIZE=1024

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
if addresses[0].version != addresses[1].version:
    raise SystemExit("the two tunnel addresses must use the same IP family")
if any(not value.endswith(f"/{addr.max_prefixlen}") or not addr.ip.is_private or
       addr.ip.is_unspecified or addr.ip.is_multicast or
       addr.ip.is_loopback or addr.ip.is_link_local or addr.ip.is_reserved or
       addr.network.num_addresses != 1 or "%" in str(addr) for addr, value in zip(addresses, sys.argv[4:6])):
    raise SystemExit("use individual private smoke addresses with /32 or /128 prefixes")
if addresses[0] == addresses[1] or ports[0] == ports[1] or not all(1 <= port <= 65535 for port in ports):
    raise SystemExit("use separate tunnel addresses and valid, distinct UDP ports")
PY
}

cleanup_interface() {
  validate_iface_name "$1"
  lab_clean_wg "$1" "$WG_DIR"
}

restore_probe_namespace() {
  if ((PROBE_IFACE_MOVED)); then
    ip -n "l42-$RUN_ID" link set dev "$IFACE_B" netns "$$" || return 1
    PROBE_IFACE_MOVED=0
  fi
  if ((PROBE_NS_CREATED)); then
    ip netns del "l42-$RUN_ID" || return 1
    PROBE_NS_CREATED=0
  fi
}

cleanup() {
  local result="$?" failed=0
  lab_owned_run || fail "refusing to clean an unowned smoke run"
  stop_recorded_pid "$RUN_DIR/agent-a.pid" agent-a || failed=1
  stop_recorded_pid "$RUN_DIR/agent-b.pid" agent-b || failed=1
  stop_recorded_pid "$RUN_DIR/controller.pid" controller || failed=1
  restore_probe_namespace || fail "could not restore smoke network namespace, preserving run directory"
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
    count="$("$PYTHON_BIN" - "$DB_PATH" "$task_type" "$NODE_A_ID" "$NODE_B_ID" <<'PY'
from pathlib import Path
import sqlite3
import sys

conn = sqlite3.connect(Path(sys.argv[1]).as_uri() + "?mode=ro", uri=True)
print(conn.execute(
    "select count(distinct node_id) from agent_tasks where type = ? and status = 'succeeded' and node_id in (?, ?)",
    sys.argv[2:],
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
  local private_a private_b psk payload
  private_a="$(wg genkey)"
  PUBLIC_A="$(printf '%s' "$private_a" | wg pubkey)"
  private_b="$(wg genkey)"
  PUBLIC_B="$(printf '%s' "$private_b" | wg pubkey)"
  psk="$(wg genpsk)"

  payload="$(printf '%s' "$private_a" | config_json "$IFACE_A" "$ADDR_A" "$PORT_A")"
  IFACE_A_ID="$(api POST "/api/nodes/$NODE_A_ID/wireguard/configs" "$payload" | json_get id)"
  payload="$(printf '%s' "$private_b" | config_json "$IFACE_B" "$ADDR_B" "$PORT_B")"
  IFACE_B_ID="$(api POST "/api/nodes/$NODE_B_ID/wireguard/configs" "$payload" | json_get id)"

  payload="$(printf '%s' "$psk" | peer_json node-b "$PUBLIC_B" "$NODE_B_ENDPOINT" "$PORT_B" "$ADDR_B")"
  api PUT "/api/wireguard/configs/$IFACE_A_ID/peer" "$payload" >/dev/null
  payload="$(printf '%s' "$psk" | peer_json node-a "$PUBLIC_A" "$NODE_A_ENDPOINT" "$PORT_A" "$ADDR_A")"
  api PUT "/api/wireguard/configs/$IFACE_B_ID/peer" "$payload" >/dev/null
}

# 移动设备会移除其地址，先确认两个 Agent 均已正确部署。
verify_deployed() {
  [[ "$(wg show "$1" public-key)" == "$3" ]] || fail "unexpected WireGuard identity on $1"
  ip -j address show dev "$1" | "$PYTHON_BIN" -c 'import json,sys
from ipaddress import ip_address, ip_interface
expected = ip_interface(sys.argv[1])
if not any(ip_address(addr["local"]) == expected.ip and addr["prefixlen"] == expected.network.prefixlen
           for link in json.load(sys.stdin) if "UP" in link["flags"] for addr in link["addr_info"]):
    raise SystemExit("expected an active WireGuard interface with the deployed address")' "$2"
}

# 只读取公开的 Peer、握手时间和字节计数。双向探测各有请求和应答，保活流量不足以通过。
verify_peer_traffic() {
  local iface="$1" peer="$2" before="$3" after handshake key rx tx old_key old_rx old_tx
  shift 3
  handshake="$("$@" wg show "$iface" latest-handshakes)"
  after="$("$@" wg show "$iface" transfer)"
  [[ "$handshake" == "$peer"$'\t'* && "${handshake#*$'\t'}" =~ ^[1-9][0-9]*$ ]] ||
    fail "expected a completed WireGuard handshake on $iface"
  [[ "$before" != *$'\n'* && "$after" != *$'\n'* ]] || fail "expected one peer on $iface"
  read -r old_key old_rx old_tx <<< "$before"
  read -r key rx tx <<< "$after"
  [[ "$old_key" == "$peer" && "$key" == "$peer" &&
     "$old_rx" =~ ^[0-9]+$ && "$old_tx" =~ ^[0-9]+$ && "$rx" =~ ^[0-9]+$ && "$tx" =~ ^[0-9]+$ ]] ||
    fail "invalid WireGuard transfer counters on $iface"
  ((rx - old_rx >= 2 * PROBE_SIZE && tx - old_tx >= 2 * PROBE_SIZE)) ||
    fail "insufficient bidirectional WireGuard traffic on $iface"
}

probe_tunnel() {
  local namespace="l42-$RUN_ID" before_a before_b
  local -a in_b=(ip netns exec "$namespace") address_flags=()
  # 在原命名空间创建的 WireGuard 设备仍经原回环 UDP 套接字通信。
  # 移走 B 端后，A 的本地路由表不能直接应答发给 B 的探测。
  ip netns add "$namespace"
  PROBE_NS_CREATED=1
  ip link set dev "$IFACE_B" netns "$namespace"
  PROBE_IFACE_MOVED=1
  ip -n "$namespace" link set dev lo up
  if [[ "$ADDR_B" == *:* ]]; then address_flags=(nodad); fi
  ip -n "$namespace" addr replace "$ADDR_B" dev "$IFACE_B" "${address_flags[@]}"
  ip -n "$namespace" link set dev "$IFACE_B" up
  ip -n "$namespace" route replace "$ADDR_A" dev "$IFACE_B"
  before_a="$(wg show "$IFACE_A" transfer)"
  before_b="$("${in_b[@]}" wg show "$IFACE_B" transfer)"
  ping -n -I "$IFACE_A" -s "$PROBE_SIZE" -c 3 -W 2 "${ADDR_B%%/*}" >/dev/null
  "${in_b[@]}" ping -n -I "$IFACE_B" -s "$PROBE_SIZE" -c 3 -W 2 "${ADDR_A%%/*}" >/dev/null
  verify_peer_traffic "$IFACE_A" "$PUBLIC_B" "$before_a"
  verify_peer_traffic "$IFACE_B" "$PUBLIC_A" "$before_b" "${in_b[@]}"

  # 停止与删除必须由原 Agent 完成。把设备交回原命名空间并确认它仍存在。
  restore_probe_namespace
  ip link set dev "$IFACE_B" up
  wg show "$IFACE_B" public-key >/dev/null
}

verify_stopped() {
  lab_unused_path "/sys/class/net/$1" || fail "smoke device remains after stop"
  if ! lab_private_file "$WG_DIR/$1.conf" || [[ ! -s "$WG_DIR/$1.conf" ]]; then
    fail "expected a private node configuration until explicit deletion"
  fi
}

verify_deleted() {
  lab_unused_wg "$1" "$WG_DIR" || fail "smoke assets remain after deletion"
  api GET "/api/nodes/$2/wireguard/configs" | "$PYTHON_BIN" -c 'import json,sys
if json.load(sys.stdin) != []:
    raise SystemExit("smoke configuration remains on controller")'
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

  verify_deployed "$IFACE_A" "$ADDR_A" "$PUBLIC_A"
  verify_deployed "$IFACE_B" "$ADDR_B" "$PUBLIC_B"
  probe_tunnel

  api POST "/api/wireguard/configs/$IFACE_A_ID/stop" >/dev/null
  api POST "/api/wireguard/configs/$IFACE_B_ID/stop" >/dev/null
  wait_for_task_type wireguard.stop_interface 2
  verify_stopped "$IFACE_A"
  verify_stopped "$IFACE_B"
  api DELETE "/api/wireguard/configs/$IFACE_A_ID?delete_node_config=true" >/dev/null
  api DELETE "/api/wireguard/configs/$IFACE_B_ID?delete_node_config=true" >/dev/null
  wait_for_task_type wireguard.delete_config 2
  verify_deleted "$IFACE_A" "$NODE_A_ID"
  verify_deleted "$IFACE_B" "$NODE_B_ID"
  INTERFACES_RESERVED=0

  trap - EXIT
  cleanup
  echo "real local smoke test passed: nodes=$NODE_A_ID,$NODE_B_ID interfaces=$IFACE_A,$IFACE_B"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
