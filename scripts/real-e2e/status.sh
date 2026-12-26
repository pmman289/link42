#!/usr/bin/env bash
set +x +a
set -euf -o pipefail
umask 077

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=scripts/real-e2e/lab.sh
source "$ROOT_DIR/scripts/real-e2e/lab.sh"
configure_real_lab

remote_status_script() {
  remote_guard
  cat <<'SH'
lab_owned_run
lab_show_process "$RUN_DIR/remote-agent.pid" remote-agent
SH
}

show_nodes() {
  lab_private_file "$RUN_DIR/state.env" || fail "missing or unsafe state file"
  WEB_TOKEN="$(sed -n "s/^LINK42_REAL_WEB_TOKEN='\([a-zA-Z0-9_-]*\)'$/\1/p" "$RUN_DIR/state.env")"
  [[ "$WEB_TOKEN" =~ ^[A-Za-z0-9_-]+$ ]] || fail "invalid web session in state file"
  api GET /api/nodes | "$PYTHON_BIN" -c 'import json,sys
for n in json.load(sys.stdin):
    print(json.dumps({k: n.get(k) for k in ("id","name","status","agent_version","agent_capabilities")}))
'
}

show_tasks() {
  lab_private_file "$DB_PATH" || fail "missing or unsafe database"
  "$PYTHON_BIN" - "$DB_PATH" <<'PY'
from pathlib import Path
import json
import sqlite3
import sys

# 任务结果可能包含敏感配置和命令的输出。仅显示排查进度所需的元数据。
conn = sqlite3.connect(Path(sys.argv[1]).as_uri() + "?mode=ro", uri=True)
for row in conn.execute("select id,node_id,type,status from agent_tasks order by id desc limit 30"):
    print(json.dumps(row))
PY
}

main() {
  lab_arguments "$@"
  validate_real_lab
  open_real_run
  local incomplete=0 controller_ready=0
  echo "== processes =="
  if lab_show_process "$RUN_DIR/controller.pid" controller; then
    controller_ready=1
  else
    incomplete=1
  fi
  lab_show_process "$RUN_DIR/local-agent.pid" local-agent || incomplete=1
  if has_remote_run; then
    remote_status_script | lab_ssh 'sh -s' || incomplete=1
  else
    incomplete=1
  fi

  echo "== nodes =="
  if ((controller_ready)); then
    show_nodes || incomplete=1
  else
    echo "controller unavailable, skipping authenticated request" >&2
  fi
  echo "== recent tasks =="
  show_tasks
  return "$incomplete"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
