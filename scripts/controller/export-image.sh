#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck disable=SC1091
. "$ROOT_DIR/scripts/lib/release.sh"
link42_usage 'scripts/controller/export-image.sh [tag]' 1 "$@"
link42_load_release_env

IMAGE_TAG="${1:-${IMAGE_TAG:-latest}}"
tagged="$(link42_tagged_image "${IMAGE_REPO:-pmman/link42}" "$IMAGE_TAG")"
IMAGE_NAME="${IMAGE_NAME:-$tagged}"
link42_check_image "$IMAGE_NAME"
OUTPUT="${OUTPUT:-dist/controller/link42-controller-$IMAGE_TAG.tar}"

cd "$ROOT_DIR"
if [[ -L "$OUTPUT" || ( -e "$OUTPUT" && ! -f "$OUTPUT" ) ]]; then
  echo 'output must be a regular file' >&2
  exit 1
fi
directory="$(dirname -- "$OUTPUT")"
mkdir -p -- "$directory"
temporary="$(mktemp -- "$directory/.link42-image-XXXXXXXX")"
trap 'rm -f -- "$temporary"' EXIT
docker save -o "$temporary" "$IMAGE_NAME"
[[ -s "$temporary" ]] || { echo 'empty Docker image export' >&2; exit 1; }
mv -fT -- "$temporary" "$OUTPUT"
printf 'Exported %s to %s\n' "$IMAGE_NAME" "$OUTPUT"
