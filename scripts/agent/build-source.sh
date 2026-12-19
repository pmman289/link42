#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck disable=SC1091
. "$ROOT_DIR/scripts/lib/release.sh"
OUT_DIR="$ROOT_DIR/dist/agent"
NAME="link42-agent-source.tar.gz"
PYTHON_BIN="$(link42_python)"

cd "$ROOT_DIR"
mkdir -p "$OUT_DIR"
VERSION="$(link42_agent_version)"
# 源码模式只需要 Python 模块，不能打包开发机同目录中的密钥、日志和本地配置。
find apps/agent packages/link42_common packages/link42_wireguard -type f -name '*.py' -print0 \
  | LC_ALL=C sort -z \
  | tar -czf "$OUT_DIR/$NAME" --null -T -

link42_write_sha256 "$OUT_DIR/$NAME"

if [[ -f "$OUT_DIR/manifest.json" ]]; then
  "$PYTHON_BIN" - "$OUT_DIR/manifest.json" "$NAME" "$VERSION" <<'PY'
import hashlib
import json
import sys
from pathlib import Path

manifest_path = Path(sys.argv[1])
asset_name = sys.argv[2]
version = sys.argv[3]
asset_path = manifest_path.parent / asset_name
manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
release = manifest.setdefault("releases", {}).setdefault(version, {})
assets = release.setdefault("assets", {})
assets["openwrt-source"] = {
    "path": asset_name,
    "sha256": hashlib.sha256(asset_path.read_bytes()).hexdigest(),
    "size": asset_path.stat().st_size,
    "install_mode": "source",
}
manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
PY
fi

echo "$OUT_DIR/$NAME"
