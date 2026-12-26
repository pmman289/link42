#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT_DIR"

# 只输出文件名，避免扫描日志把误提交的凭据再次扩散到 CI 日志。
pattern='l42(agent|web)_[A-Za-z0-9_-]{20,}|l42lg_[A-Za-z0-9_-]{6,}_[A-Za-z0-9_-]{20,}'
scan_tracked_files() {
  local matches status
  if matches="$(git grep "$@" -I -l -E "$pattern" -- .)"; then
    echo "检测到疑似 Link42 明文凭据，请删除或替换为明显占位符。" >&2
    printf '%s\n' "$matches" >&2
    return 1
  else
    status=$?
    if [[ "$status" != 1 ]]; then
      echo "无法完成凭据扫描，git grep 退出码为 $status。" >&2
      return "$status"
    fi
  fi
}

scan_tracked_files --cached
scan_tracked_files

echo "未发现 Link42 明文凭据。"
