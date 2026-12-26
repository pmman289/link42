#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck disable=SC1091
. "$ROOT_DIR/scripts/lib/release.sh"
link42_usage '[VERIFY_ONLY=1] [IMAGE_TAG=tag] scripts/release-all.sh' 0 "$@"
link42_load_release_env
link42_check_flags SKIP_CONTROLLER VERIFY_ONLY

IMAGE_TAG="${IMAGE_TAG:-$(date +%Y%m%d-%H%M%S)}"
IMAGE_REPO="${IMAGE_REPO:-pmman/link42}"
SKIP_CONTROLLER="${SKIP_CONTROLLER:-0}"

if [[ "$SKIP_CONTROLLER" == 1 ]]; then
  link42_log 'controller release skipped'
  exit 0
fi

link42_tagged_image "$IMAGE_REPO" "$IMAGE_TAG" >/dev/null
export IMAGE_REPO IMAGE_TAG
exec "$ROOT_DIR/scripts/controller/publish-dockerhub.sh"
