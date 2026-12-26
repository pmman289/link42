#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck disable=SC1091
. "$ROOT_DIR/scripts/lib/release.sh"
link42_usage 'scripts/agent/build-source.sh [output-directory]' 1 "$@"
PYTHON_BIN="$(link42_python)"
OUT_DIR="${1:-$ROOT_DIR/dist/agent}"
"$PYTHON_BIN" "$ROOT_DIR/scripts/agent/build_assets.py" source "$OUT_DIR"
printf '%s/link42-agent-source.tar.gz\n' "${OUT_DIR%/}"
