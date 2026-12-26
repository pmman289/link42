#!/usr/bin/env bash

# Keep the venv's final symlink so a later cd cannot change the interpreter.
link42_python() {
  local executable directory
  if [[ -n "${PYTHON_BIN:-}" ]]; then
    executable="$(type -P -- "$PYTHON_BIN")" || { echo 'PYTHON_BIN not found' >&2; return 1; }
  elif [[ -x "$ROOT_DIR/.venv/bin/python" ]]; then
    executable="$ROOT_DIR/.venv/bin/python"
  else
    executable="$(type -P python3)" || { echo 'Python 3.11 or later is required' >&2; return 1; }
  fi
  directory="$(cd -- "$(dirname -- "$executable")" && pwd)" || return 1
  printf '%s/%s\n' "$directory" "$(basename -- "$executable")"
}

link42_agent_version() {
  "$PYTHON_BIN" - "$ROOT_DIR" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
from scripts.agent.release_assets import PROJECT, VERSION_FILE, read_bytes, version_constants
print(version_constants(read_bytes(PROJECT / VERSION_FILE, 65536))[0])
PY
}

link42_log() {
  printf '\n[%s] %s\n' "$(date '+%H:%M:%S')" "$*"
}

# Check the command line before loading any executable configuration. In
# particular, never interpret an ignored --dry-run option as permission to push.
link42_usage() {
  local synopsis="$1" maximum="$2"
  shift 2
  if [[ "${1:-}" == --help || "${1:-}" == -h ]]; then
    printf 'Usage: %s\n' "$synopsis"
    exit 0
  fi
  if (( $# > maximum )) || [[ $# == 1 && ( -z "${1:-}" || "${1:-}" == -* ) ]]; then
    printf 'Usage: %s\n' "$synopsis" >&2
    exit 2
  fi
}

link42_check_flags() {
  local flag
  for flag in "$@"; do
    if [[ -v "$flag" && "${!flag}" != 0 && "${!flag}" != 1 ]]; then
      printf '%s must be 0 or 1\n' "$flag" >&2
      return 1
    fi
  done
}

link42_check_image() {
  # Exclude option injection, credentials and control characters before logging.
  if [[ ! "$1" =~ ^[A-Za-z0-9][A-Za-z0-9._:/-]*(@sha256:[0-9a-f]{64})?$ ]]; then
    echo 'invalid Docker image reference' >&2
    return 1
  fi
}

link42_tagged_image() {
  if [[ ! "$2" =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$ || "$1" == *@* ]]; then
    echo 'invalid Docker repository or tag' >&2
    return 1
  fi
  link42_check_image "$1:$2" || return 1
  printf '%s:%s\n' "$1" "$2"
}

link42_registry_digest() {
  local digest
  # Read the complete output. Early exit in awk could mask a failed inspection.
  digest="$(docker buildx imagetools inspect "$1" | awk '$1 == "Digest:" && !seen++ {print $2}')" || return 1
  if [[ ! "$digest" =~ ^sha256:[a-f0-9]{64}$ ]]; then
    echo 'registry returned no valid image digest' >&2
    return 1
  fi
  printf '%s\n' "$digest"
}

# This is an explicitly trusted Bash file. Its commands run with the caller's
# permissions. Only accept regular files owned by the caller or root.
link42_load_release_env() {
  local env_file="${1:-$ROOT_DIR/scripts/release.env}" mode owner
  [[ -e "$env_file" || -L "$env_file" ]] || return 0
  if [[ ! -f "$env_file" || -L "$env_file" ]]; then
    echo 'release configuration must be a regular file' >&2
    return 1
  fi
  mode="$(stat -c '%a' -- "$env_file")" || return 1
  owner="$(stat -c '%u' -- "$env_file")" || return 1
  if (( (owner != EUID && owner != 0) || (8#$mode & 022) != 0 )); then
    echo 'unsafe release configuration owner or permissions' >&2
    return 1
  fi

  local vars=(
    IMAGE_REPO IMAGE_TAG IMAGE_NAME PUSH_LATEST SKIP_VERIFY LOCAL_VERIFY VERIFY_ONLY TEST_CONTAINER
    TEST_VOLUME SKIP_CONTROLLER SKIP_PREPARE_AGENT_RELEASES REBUILD_AGENT_RELEASES
    LINK42_AGENT_PLATFORM LINK42_AGENT_BUILD_MODE LINK42_AGENT_BUILD_IMAGE
    LINK42_WEB_BUILD_IMAGE PYTHON_BIN DOCKERFILE OUTPUT
  )
  # Merge only after the whole file has succeeded. NUL delimiters preserve
  # quotes, embedded equals signs, whitespace and multi-line values.
  local var assignment complete=0
  local -a assignments=()
  while IFS= read -r -d '' assignment; do
    if [[ -z "$assignment" ]]; then
      complete=1
      break
    fi
    assignments+=("$assignment")
  done < <(
    set -e
    set +u
    set -a
    # shellcheck disable=SC1090
    . "$env_file" >&2
    config_status=$?
    (( config_status == 0 )) || exit "$config_status"
    set +a
    for var in "${vars[@]}"; do
      if [[ -v $var ]]; then
        printf '%s=%s\0' "$var" "${!var}"
      fi
    done
    printf '\0'
  )

  if (( ! complete )); then
    printf 'failed to load release configuration %s\n' "$env_file" >&2
    return 1
  fi
  for assignment in "${assignments[@]}"; do
    var="${assignment%%=*}"
    if [[ ! -v $var ]]; then
      export "$var=${assignment#*=}"
    fi
  done
}
