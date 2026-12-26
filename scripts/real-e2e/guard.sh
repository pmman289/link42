#!/bin/sh
# 供本地和现有 SSH 会话共用。只检查本轮明确指定的进程、文件和接口。

lab_private_dir() {
  [ -d "$1" ] && [ ! -L "$1" ] &&
    [ "$(realpath -e -- "$1")" = "$1" ] &&
    [ "$(stat -c '%u:%a' -- "$1")" = "$(command id -u):700" ]
}

lab_private_file() {
  [ -f "$1" ] && [ ! -L "$1" ] &&
    [ "$(stat -c '%u:%a:%h' -- "$1")" = "$(command id -u):600:1" ]
}

lab_owned_run() {
  lab_private_dir "$RUN_DIR" &&
    lab_private_file "$RUN_MARKER" &&
    [ -n "$RUN_ID" ] && [ "$(cat "$RUN_MARKER")" = "$RUN_ID" ]
}

lab_valid_pid() {
  case "$1" in
    ''|0*|1|*[!0-9]*) return 1 ;;
  esac
  [ "${#1}" -le 10 ] && [ "$1" -le 2147483647 ]
}

lab_owns_pid() {
  lab_valid_pid "$1" && [ -n "$RUN_ID" ] &&
    grep -Fxzq -- "LINK42_LAB_PROCESS=$RUN_ID:$2" "/proc/$1/environ" 2>/dev/null
}

lab_show_process() {
  lab_private_file "$1" || return 1
  lab_pid=$(cat "$1") || return 1
  lab_owns_pid "$lab_pid" "$2" || {
    printf '%s is stopped or no longer belongs to this run\n' "$2" >&2
    return 1
  }
  ps -p "$lab_pid" -o pid,comm,etime
}

lab_unused_path() {
  if [ -e "$1" ] || [ -L "$1" ]; then
    printf 'refusing to reuse an existing lab asset: %s\n' "$1" >&2
    return 1
  fi
}

# 拒绝已有的配置、备份、网络接口和已启用的同名实例。调用前已校验接口名。
lab_unused_wg() (
  [ "$(realpath -m -- "$2")" = "$2" ] || exit 1
  set +f
  for target in "/sys/class/net/$1" "$2/$1.conf" "$2/$1.conf.link42-backup" \
    "$2/$1.conf.link42-backup-"* "/etc/systemd/system/wg-quick@$1.service" \
    "/etc/systemd/system/"*.wants/"wg-quick@$1.service"; do
    lab_unused_path "$target" || exit 1
  done
)

lab_unused_mimic() (
  [ "$(realpath -m -- /etc/mimic)" = /etc/mimic ] || exit 1
  [ "$(realpath -m -- /etc/link42/middleware/mimic)" = /etc/link42/middleware/mimic ] || exit 1
  set +f
  for target in "/etc/mimic/$1.conf" "/etc/link42/middleware/mimic/$1" \
    "/etc/systemd/system/mimic@$1.service" "/etc/systemd/system/"*.wants/"mimic@$1.service"; do
    lab_unused_path "$target" || exit 1
  done
)

lab_unused_interfaces() (
  set -f
  for iface in $1; do lab_unused_wg "$iface" /etc/wireguard || exit 1; done
  for iface in $2; do lab_unused_mimic "$iface" || exit 1; done
)
