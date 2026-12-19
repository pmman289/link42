#!/usr/bin/env bash

# 按显式配置、项目虚拟环境、系统 Python 3 的顺序选择解释器。
link42_python() {
  if [[ -n "${PYTHON_BIN:-}" ]]; then
    command -v "$PYTHON_BIN" || { echo "Python not found: $PYTHON_BIN" >&2; return 1; }
  elif [[ -x "$ROOT_DIR/.venv/bin/python" ]]; then
    printf '%s\n' "$ROOT_DIR/.venv/bin/python"
  else
    command -v python3 || { echo 'Python 3 is required; set PYTHON_BIN.' >&2; return 1; }
  fi
}

# 三个构建入口使用同一份 Agent 版本。只读取常量，不导入运行时代码。
link42_version_constant() {
  "$PYTHON_BIN" - "$ROOT_DIR/packages/link42_common/version.py" "$1" <<'PY'
import ast
from pathlib import Path
import sys

module = ast.parse(Path(sys.argv[1]).read_text(encoding="utf-8"))
for line in module.body:
    if isinstance(line, ast.Assign) and any(isinstance(name, ast.Name) and name.id == sys.argv[2] for name in line.targets):
        print(ast.literal_eval(line.value))
        break
else:
    raise SystemExit(f"{sys.argv[2]} not found")
PY
}

link42_agent_version() {
  link42_version_constant AGENT_VERSION
}

# 输出带时间戳的发布日志。
link42_log() {
  printf '\n[%s] %s\n' "$(date '+%H:%M:%S')" "$*"
}

# 读取发布环境文件并导出允许的变量。
link42_load_release_env() {
  local env_file="${1:-$ROOT_DIR/scripts/release.env}"
  [[ -f "$env_file" ]] || return 0

  local vars=(
    IMAGE_REPO
    IMAGE_TAG
    IMAGE_NAME
    PUSH_LATEST
    SKIP_VERIFY
    LOCAL_VERIFY
    TEST_CONTAINER
    TEST_VOLUME
    SKIP_CONTROLLER
    SKIP_PREPARE_AGENT_RELEASES
    REBUILD_AGENT_RELEASES
    LINK42_AGENT_PLATFORM
    LINK42_AGENT_BUILD_MODE
    LINK42_AGENT_BUILD_IMAGE
    LINK42_WEB_BUILD_IMAGE
    PYTHON_BIN
    DOCKERFILE
    OUTPUT
  )

  # 只在子 shell 加载受信任的配置文件。用 NUL 分隔赋值，原样保留空格、
  # 引号、等号和换行。读到末尾的空记录后再一次性合并，加载失败不改变调用者。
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

# 检查发布流程所需文件是否存在。
link42_require_files() {
  local file
  for file in "$@"; do
    [[ -f "$file" ]] || {
      echo "missing required file: $file" >&2
      return 1
    }
  done
}

# 为指定文件生成 sha256 校验文件。
link42_write_sha256() {
  local file="$1"
  local dir base
  dir="$(dirname "$file")"
  base="$(basename "$file")"
  (cd "$dir" && sha256sum "$base") > "$file.sha256"
}

# 校验文件内容是否匹配 sha256 文件。
link42_verify_sha256() {
  local file="$1"
  local checksum_file="$2"
  local expected actual

  [[ -f "$file" ]] || {
    echo "missing file for checksum verification: $file" >&2
    return 1
  }
  [[ -f "$checksum_file" ]] || {
    echo "missing checksum file: $checksum_file" >&2
    return 1
  }

  expected="$(awk 'NF {print $1; exit}' "$checksum_file")"
  actual="$(sha256sum "$file" | awk '{print $1}')"
  if [[ -z "$expected" || "$actual" != "$expected" ]]; then
    echo "sha256 mismatch: $file expected=$expected actual=$actual" >&2
    return 1
  fi
  printf '%s: OK\n' "$file"
}

# 从日志中遮盖可能的敏感字段。
link42_redact_secrets() {
  sed -E 's/(password|PASSWORD|token|TOKEN|secret|SECRET)=[^ ]+/\1=<redacted>/g'
}
