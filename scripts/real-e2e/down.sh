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

cleanup_local_iface() (
  validate_iface_list "$1" wg
  # 只有已校验的单接口清理允许展开该接口的旧备份名。
  set +f
  lab_clean_wg "$1" /etc/wireguard
)

remote_cleanup_script() {
  remote_guard
  cat "$LAB_DIR/cleanup.sh"
  printf '\nWG_IFACES=%s\nMIMIC_IFACES=%s\n' \
    "$(shell_quote "$REMOTE_WG_IFACES")" "$(shell_quote "$REMOTE_MIMIC_IFACES")"
  cat <<'SH'
if [ ! -e "$RUN_DIR" ] && [ ! -L "$RUN_DIR" ]; then exit 0; fi
lab_owned_run || { echo 'refusing to clean foreign remote run' >&2; exit 1; }
stop_recorded_pid "$RUN_DIR/remote-agent.pid" remote-agent
for iface in $WG_IFACES; do lab_clean_wg "$iface" /etc/wireguard; done
for iface in $MIMIC_IFACES; do lab_clean_mimic "$iface"; done
agent_dir="$RUN_DIR/remote-agent"
if [ -e "$agent_dir" ] || [ -L "$agent_dir" ]; then
  lab_private_dir "$agent_dir" || { echo 'unsafe remote agent directory' >&2; exit 1; }
  rm -f -- "$agent_dir/start-agent.sh" "$agent_dir/agent-src.tar.gz"
  rm -rf -- "$agent_dir/apps" "$agent_dir/packages"
  rmdir -- "$agent_dir"
fi
rm -f -- "$RUN_DIR/remote-agent.log" "$RUN_MARKER"
rmdir -- "$RUN_DIR"
SH
}

main() {
  local iface
  lab_arguments "$@"
  validate_real_lab
  open_real_run
  if has_remote_run; then
    remote_cleanup_script | lab_ssh 'sh -s' || fail "remote cleanup failed, preserving local state"
    rm -f -- "$RUN_DIR/remote-created"
  fi
  stop_recorded_pid "$RUN_DIR/local-agent.pid" local-agent
  stop_recorded_pid "$RUN_DIR/controller.pid" controller
  for iface in $LOCAL_WG_IFACES; do cleanup_local_iface "$iface"; done
  for iface in $LOCAL_MIMIC_IFACES; do lab_clean_mimic "$iface"; done
  remove_lab_files
  echo "[link42-real-e2e] cleaned lab files and declared interfaces. Shared middleware and packages were retained."
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
