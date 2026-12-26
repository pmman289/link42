#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck disable=SC1091
. "$ROOT_DIR/scripts/lib/release.sh"
link42_usage 'scripts/agent/build-x64.sh' 0 "$@"
PYTHON_BIN="$(link42_python)"
OUT_DIR="$ROOT_DIR/dist/agent"
NAME="link42-agent-linux-x64"
PLATFORM_KEY="${LINK42_AGENT_PLATFORM:-linux-x64-glibc2.31}"
BUILD_MODE="${LINK42_AGENT_BUILD_MODE:-docker}"
BUILD_IMAGE="${LINK42_AGENT_BUILD_IMAGE:-python:3.11-slim-bullseye}"
PYINSTALLER_VERSION=6.22.3
BUILDER="$ROOT_DIR/scripts/agent/build_assets.py"

if [[ ! "$PLATFORM_KEY" =~ ^linux-x64(-glibc[0-9]+\.[0-9]+)?$ ]]; then
  echo 'LINK42_AGENT_PLATFORM must describe Linux x64' >&2
  exit 1
fi

# Both the bootloader and bundled Python must work on the advertised libc.
write_release_files() {
  local version="$1" binary="${2:-$OUT_DIR/$NAME}" build_glibc="${3:-}"
  if [[ "$PLATFORM_KEY" != linux-x64 ]]; then
    LC_ALL=C readelf --version-info "$binary" | "$PYTHON_BIN" -c '
import re, sys
target = tuple(map(int, sys.argv[1].split(".")))
required = [tuple(map(int, value.split("."))) for value in
            re.findall(r"GLIBC_([0-9]+(?:\.[0-9]+)+)", sys.stdin.read())]
if not required:
    raise SystemExit("cannot verify ELF glibc compatibility")
if sys.argv[2]:
    required.append(tuple(map(int, sys.argv[2].split("."))))
if max(required) > target:
    raise SystemExit("build requires glibc %s, exceeding platform label %s" %
                     (".".join(map(str, max(required))), sys.argv[1]))
' "${PLATFORM_KEY#linux-x64-glibc}" "$build_glibc"
  fi
  "$PYTHON_BIN" "$BUILDER" binary "$OUT_DIR" "$binary" "$version" "${@:4}"
}

if [[ "$(uname -m)" != "x86_64" && "$BUILD_MODE" == local ]] ||
   [[ "$(uname -s)" != Linux && "$BUILD_MODE" == local ]]; then
  echo 'Local builds require Linux x86_64. Use Docker with linux/amd64 support.' >&2
  exit 1
fi
if [[ "$BUILD_MODE" != local && "$BUILD_MODE" != docker ]]; then
  echo 'LINK42_AGENT_BUILD_MODE must be local or docker' >&2
  exit 1
fi
if [[ "$PLATFORM_KEY" != linux-x64 ]] && ! command -v readelf >/dev/null; then
  echo 'readelf is required (install binutils)' >&2
  exit 1
fi

WORK="$(mktemp -d)"
trap 'rm -rf -- "$WORK"' EXIT
WORK="$(cd -- "$WORK" && pwd -P)"
VERSION="$(link42_agent_version)"
SOURCE_DIGEST="$("$PYTHON_BIN" "$BUILDER" snapshot "$WORK/src")"
BINARY="$WORK/dist/$NAME"
mkdir -p "$WORK/dist"
# The build container gets only a read-only snapshot of the Agent modules.
# Capture the binary over stdout, so no host directory is writable by container root.
if [[ "$BUILD_MODE" == docker ]]; then
  link42_check_image "$BUILD_IMAGE"
  docker run --rm --platform linux/amd64 \
    --mount "type=bind,src=$WORK/src,target=/src,readonly" -w /src \
    --entrypoint sh "$BUILD_IMAGE" -ec '
      {
        apt-get -o Acquire::Retries=3 update
        apt-get -o Acquire::Retries=3 install -y --no-install-recommends binutils
        python -m pip install --no-cache-dir --timeout 120 --retries 5 "pyinstaller==$2"
        PYTHONHASHSEED=0 python -m PyInstaller --clean --noconfirm --onefile \
          --name "$1" --distpath /tmp/dist --workpath /tmp/work --specpath /tmp/spec \
          --paths /src/apps/agent --paths /src/packages /src/apps/agent/agent_entry.py
      } >&2
      getconf GNU_LIBC_VERSION
      cat "/tmp/dist/$1"
    ' sh "$NAME" "$PYINSTALLER_VERSION" > "$WORK/result"
  IFS= read -r libc < "$WORK/result"
  tail -n +2 "$WORK/result" > "$BINARY"
else
  if ! "$PYTHON_BIN" -m PyInstaller --version >/dev/null 2>&1; then
    echo "Install 'pyinstaller==$PYINSTALLER_VERSION' in the selected Python environment." >&2
    exit 1
  fi
  libc="$(getconf GNU_LIBC_VERSION)"
  (
    cd "$WORK/src"
    unset PYTHONPATH
    PYTHONHASHSEED=0 "$PYTHON_BIN" -m PyInstaller --clean --noconfirm --onefile \
      --name "$NAME" --distpath "$WORK/dist" --workpath "$WORK/work" --specpath "$WORK/spec" \
      --paths "$WORK/src/apps/agent" --paths "$WORK/src/packages" "$WORK/src/apps/agent/agent_entry.py"
  )
fi
if [[ ! "$libc" =~ ^glibc[[:space:]][0-9]+\.[0-9]+$ ]]; then
  echo 'Could not identify build glibc' >&2
  exit 1
fi
write_release_files "$VERSION" "$BINARY" "${libc#glibc }" "$SOURCE_DIGEST"
printf '%s\n' "$OUT_DIR/$NAME"
