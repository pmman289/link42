#!/bin/sh
# 本文件由清理入口加载，兼容远端 POSIX sh。不得通过 PID 文件强杀其他进程。

stop_pid() {
  lab_valid_pid "${1:-}" || {
    echo 'refusing invalid process ID' >&2
    return 1
  }
  case "${2:-}" in
    agent-a|agent-b|local-agent|remote-agent|controller) ;;
    *) echo 'unknown lab process role' >&2; return 1 ;;
  esac
  [ -d "/proc/$1" ] || return 0
  lab_owns_pid "$1" "$2" || {
    echo 'refusing to stop a process outside this lab run' >&2
    return 1
  }
  kill -TERM "$1" 2>/dev/null || [ ! -d "/proc/$1" ] || return 1
  attempts=0
  while lab_owns_pid "$1" "$2"; do
    attempts=$((attempts + 1))
    [ "$attempts" -lt 100 ] || {
      echo 'lab process did not stop, keeping run directory' >&2
      return 1
    }
    sleep 0.1
  done
}

stop_recorded_pid() {
  if [ -e "$1" ] || [ -L "$1" ]; then
    lab_private_file "$1" || { echo 'unsafe lab PID file' >&2; return 1; }
    stop_pid "$(cat "$1")" "$2" || return 1
    rm -f -- "$1"
  fi
}

# 外层始终禁用接口列表的 glob。进入单接口清理后才允许匹配该接口的旧备份。
lab_clean_wg() (
  case "$1" in
    l42?*) ;;
    *) echo 'invalid test interface name' >&2; exit 1 ;;
  esac
  case "$1" in *[!A-Za-z0-9_-]*) exit 1 ;; esac
  [ "${#1}" -le 15 ] || exit 1
  [ "$(realpath -m -- "$2")" = "$2" ] || exit 1
  [ ! -L "$2/$1.conf" ] || exit 1
  if [ -f "$2/$1.conf" ]; then
    systemctl disable --now "wg-quick@$1.service" >/dev/null 2>&1 || {
      echo 'could not disable lab WireGuard service' >&2
      exit 1
    }
  fi
  if [ -e "/sys/class/net/$1" ]; then
    [ -f "$2/$1.conf" ] || { echo 'unrecognized lab interface' >&2; exit 1; }
    wg-quick down "$2/$1.conf" >/dev/null 2>&1 || {
      echo 'could not stop lab WireGuard interface' >&2
      exit 1
    }
  fi
  set +f
  rm -f -- "$2/$1.conf" "$2/$1.conf.link42-backup" "$2/$1.conf.link42-backup-"*
)

lab_clean_mimic() (
  case "$1" in ''|.*|-*|*[!A-Za-z0-9_.-]*) exit 1 ;; esac
  [ "${#1}" -le 15 ] || exit 1
  config="/etc/mimic/$1.conf"
  directory="/etc/link42/middleware/mimic/$1"
  [ "$(realpath -m -- "$config")" = "$config" ] || exit 1
  [ "$(realpath -m -- "$directory")" = "$directory" ] || exit 1
  if [ -e "$config" ]; then
    if [ ! -f "$config" ] ||
       [ "$(head -n 1 "$config")" != '# BEGIN Link42 managed mimic filters' ] ||
       [ "$(tail -n 1 "$config")" != '# END Link42 managed mimic filters' ]; then
        echo 'refusing to remove non-lab mimic configuration' >&2
        exit 1
    fi
    systemctl disable --now "mimic@$1.service" >/dev/null 2>&1 || {
      echo 'could not disable lab mimic service' >&2
      exit 1
    }
    rm -f -- "$config" || exit 1
  fi
  if [ -d "$directory" ]; then
    set +f
    rm -f -- "$directory"/*.conf "$directory"/*.paused || exit 1
    rmdir -- "$directory"
  fi
)
