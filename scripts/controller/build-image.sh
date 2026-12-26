#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck disable=SC1091
. "$ROOT_DIR/scripts/lib/release.sh"
link42_usage 'scripts/controller/build-image.sh' 0 "$@"
link42_load_release_env
link42_check_flags SKIP_PREPARE_AGENT_RELEASES REBUILD_AGENT_RELEASES
PYTHON_BIN="$(link42_python)"
export PYTHON_BIN
IMAGE_NAME="${IMAGE_NAME:-$(link42_tagged_image "${IMAGE_REPO:-pmman/link42}" "${IMAGE_TAG:-latest}")}"
link42_check_image "$IMAGE_NAME"
DOCKERFILE="${DOCKERFILE:-Dockerfile.controller}"

cd "$ROOT_DIR"
if [[ "${SKIP_PREPARE_AGENT_RELEASES:-0}" != "1" ]]; then
  scripts/agent/prepare-release-assets.sh >/dev/null
fi
"$PYTHON_BIN" scripts/agent/verify-release-assets.py dist/controller-agent-releases --current
docker build --build-arg LINK42_AGENT_ASSETS=agent-prepared \
  --build-arg "LINK42_AGENT_BUILD_MODE=${LINK42_AGENT_BUILD_MODE:-docker}" \
  --build-arg "LINK42_AGENT_BUILD_IMAGE=${LINK42_AGENT_BUILD_IMAGE:-python:3.11-slim-bullseye}" \
  --build-arg "LINK42_AGENT_PLATFORM=${LINK42_AGENT_PLATFORM:-linux-x64-glibc2.31}" \
  -f "$DOCKERFILE" -t "$IMAGE_NAME" .
printf 'Built %s\n' "$IMAGE_NAME"
