#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck disable=SC1091
. "$ROOT_DIR/scripts/lib/release.sh"
link42_usage '[VERIFY_ONLY=1] scripts/controller/push-image.sh [tag]' 1 "$@"
link42_load_release_env
link42_check_flags VERIFY_ONLY
IMAGE_REPO="${IMAGE_REPO:-pmman/link42}"
IMAGE_TAG="${1:-${IMAGE_TAG:-latest}}"
IMAGE_NAME="$(link42_tagged_image "$IMAGE_REPO" "$IMAGE_TAG")"

if [[ "${VERIFY_ONLY:-0}" == 1 ]]; then
  exec "$ROOT_DIR/scripts/controller/publish-dockerhub.sh" "$IMAGE_TAG"
fi

# Use exactly the same verification and agent-prepared stage as local builds.
IMAGE_NAME="$IMAGE_NAME" "$ROOT_DIR/scripts/controller/build-image.sh"
docker push "$IMAGE_NAME"
digest="$(link42_registry_digest "$IMAGE_NAME")"
printf 'Pushed %s (%s@%s)\n' "$IMAGE_NAME" "$IMAGE_REPO" "$digest"
