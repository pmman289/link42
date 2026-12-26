#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck disable=SC1091
. "$ROOT_DIR/scripts/lib/release.sh"
link42_usage 'scripts/agent/prepare-release-assets.sh [output-directory]' 1 "$@"
PYTHON_BIN="$(link42_python)"
export PYTHON_BIN
OUT_DIR="${1:-"$ROOT_DIR/dist/controller-agent-releases"}"
BUILDER="$ROOT_DIR/scripts/agent/build_assets.py"

link42_check_flags REBUILD_AGENT_RELEASES
decision="$("$PYTHON_BIN" "$BUILDER" inspect "$OUT_DIR")"
case "$decision" in
  rebuild) "$ROOT_DIR/scripts/agent/build-x64.sh" >/dev/null ;;
  reuse) ;;
  *) echo 'invalid build cache inspection result' >&2; exit 1 ;;
esac

# Relative destinations refer to the caller's working directory.
"$PYTHON_BIN" "$BUILDER" prepare "$OUT_DIR"
printf '%s\n' "$OUT_DIR"
