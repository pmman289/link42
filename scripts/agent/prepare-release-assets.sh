#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck disable=SC1091
. "$ROOT_DIR/scripts/lib/release.sh"
SRC_DIR="$ROOT_DIR/dist/agent"
OUT_DIR="${1:-"$ROOT_DIR/dist/controller-agent-releases"}"
PYTHON_BIN="$(link42_python)"

cd "$ROOT_DIR"
mkdir -p "$OUT_DIR"

# 读取现有 Agent 发布清单中的 latest 版本。
manifest_latest() {
  "$PYTHON_BIN" - "$SRC_DIR/manifest.json" "${LINK42_AGENT_PLATFORM:-linux-x64-glibc2.31}" <<'PY'
import json
import sys
from pathlib import Path

path = Path(sys.argv[1])
if not path.exists():
    raise SystemExit(1)
try:
    manifest = json.loads(path.read_text(encoding="utf-8"))
    version = manifest["latest"]
    assets = manifest["releases"][version]["assets"]
    for key in {"linux-x64", sys.argv[2]}:
        asset = path.parent / assets[key]["path"]
        if not asset.is_file() or not asset.with_name(asset.name + ".sha256").is_file():
            raise SystemExit(1)
    print(version, "source" if "openwrt-source" in assets else "binary")
except (KeyError, TypeError, ValueError):
    raise SystemExit(1)
PY
}

# 判断 Agent 输入源码是否比目标产物更新。
agent_inputs_newer_than() {
  local target="$1"
  [[ -f "$target" ]] || return 0
  [[ -n "$(
    find \
      "$ROOT_DIR/apps/agent" \
      "$ROOT_DIR/packages/link42_common" \
      "$ROOT_DIR/packages/link42_wireguard" \
      -type f \
      -name '*.py' \
      -newer "$target" \
      -print \
      -quit
  )" ]]
}

expected_version="$(link42_agent_version)"
current_manifest_latest=""
manifest_kind=""
if [[ -f "$SRC_DIR/manifest.json" ]]; then
  # 缺少源码条目只需补建源码包，无需重新运行 PyInstaller。
  read -r current_manifest_latest manifest_kind <<<"$(manifest_latest || true)"
fi

needs_binary_rebuild=0
if [[ "${REBUILD_AGENT_RELEASES:-0}" == "1" \
  || "$current_manifest_latest" != "$expected_version" \
  || ! -f "$SRC_DIR/link42-agent-linux-x64" \
  || ! -f "$SRC_DIR/link42-agent-linux-x64.sha256" ]]; then
  needs_binary_rebuild=1
elif [[ "$ROOT_DIR/scripts/agent/build-x64.sh" -nt "$SRC_DIR/link42-agent-linux-x64" \
  || "$ROOT_DIR/scripts/lib/release.sh" -nt "$SRC_DIR/link42-agent-linux-x64" ]] \
  || agent_inputs_newer_than "$SRC_DIR/link42-agent-linux-x64"; then
  needs_binary_rebuild=1
fi

if [[ "$needs_binary_rebuild" == "1" ]]; then
  "$ROOT_DIR/scripts/agent/build-x64.sh" >/dev/null
fi

# 二进制构建会重写 manifest.json，需要同时把源码条目补回新清单。
needs_source_rebuild=0
if [[ "$needs_binary_rebuild" == "1" \
  || "$manifest_kind" != "source" \
  || ! -f "$SRC_DIR/link42-agent-source.tar.gz" \
  || ! -f "$SRC_DIR/link42-agent-source.tar.gz.sha256" ]]; then
  needs_source_rebuild=1
elif [[ "$ROOT_DIR/scripts/agent/build-source.sh" -nt "$SRC_DIR/link42-agent-source.tar.gz" ]] \
  || agent_inputs_newer_than "$SRC_DIR/link42-agent-source.tar.gz"; then
  needs_source_rebuild=1
fi

if [[ "$needs_source_rebuild" == "1" ]]; then
  "$ROOT_DIR/scripts/agent/build-source.sh" >/dev/null
fi

if [[ -f "$SRC_DIR/manifest.json" ]]; then
  cp "$SRC_DIR/manifest.json" "$OUT_DIR/manifest.json"
  while IFS= read -r file; do
    cp "$file" "$OUT_DIR/$(basename "$file")"
  done < <(find "$SRC_DIR" -maxdepth 1 -type f -name 'link42-agent-*' | sort)
else
  echo "missing Agent release manifest after build" >&2
  exit 1
fi

"$PYTHON_BIN" "$ROOT_DIR/scripts/agent/verify-release-assets.py" "$OUT_DIR"
echo "$OUT_DIR"
