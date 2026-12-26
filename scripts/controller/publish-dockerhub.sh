#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck disable=SC1091
. "$ROOT_DIR/scripts/lib/release.sh"
link42_usage '[VERIFY_ONLY=1] scripts/controller/publish-dockerhub.sh [tag]' 1 "$@"
link42_load_release_env
link42_check_flags PUSH_LATEST SKIP_VERIFY LOCAL_VERIFY VERIFY_ONLY SKIP_PREPARE_AGENT_RELEASES REBUILD_AGENT_RELEASES
PYTHON_BIN="$(link42_python)"
export PYTHON_BIN

IMAGE_REPO="${IMAGE_REPO:-pmman/link42}"
IMAGE_TAG="${1:-${IMAGE_TAG:-$(date +%Y%m%d-%H%M%S)}}"
IMAGE_NAME="$(link42_tagged_image "$IMAGE_REPO" "$IMAGE_TAG")"
PUSH_LATEST="${PUSH_LATEST:-1}"
SKIP_VERIFY="${SKIP_VERIFY:-0}"
LOCAL_VERIFY="${LOCAL_VERIFY:-1}"
VERIFY_ONLY="${VERIFY_ONLY:-0}"
LINK42_WEB_BUILD_IMAGE="${LINK42_WEB_BUILD_IMAGE:-node:24-bookworm-slim}"
if [[ "$VERIFY_ONLY" == 1 && "$LOCAL_VERIFY" != 1 ]]; then
  echo 'VERIFY_ONLY requires LOCAL_VERIFY=1' >&2
  exit 1
fi
cd "$ROOT_DIR"

if [[ "$SKIP_VERIFY" != 1 ]]; then
  bash scripts/check-shell-syntax.sh
  link42_log 'running Python tests and compilation checks'
  "$PYTHON_BIN" -m pytest -q
  "$PYTHON_BIN" -m compileall -q apps/api apps/agent packages tests scripts/agent scripts/controller

  # Install from the lock file without mounting the developer's checkout writable.
  link42_log 'running web tests and production build'
  link42_check_image "$LINK42_WEB_BUILD_IMAGE"
  docker build --build-arg "WEB_IMAGE=$LINK42_WEB_BUILD_IMAGE" -f - . <<'DOCKERFILE'
ARG WEB_IMAGE
FROM ${WEB_IMAGE}
WORKDIR /src/apps/web
COPY apps/web/package*.json ./
RUN npm ci --no-fund
COPY apps/web/ ./
RUN npm test && npm run build
DOCKERFILE
  git diff --check
  git diff --cached --check
fi

link42_log "building controller image $IMAGE_NAME"
IMAGE_NAME="$IMAGE_NAME" scripts/controller/build-image.sh
image_id="$(docker image inspect --format '{{.Id}}' "$IMAGE_NAME")"
[[ "$image_id" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo 'missing local image ID' >&2; exit 1; }

# Verify labels on both resources before cleanup. A caller-supplied name only
# changes the prefix. Never remove or change ownership of an existing user volume.
owns_test_volume() {
  [[ "$(docker volume inspect --format '{{index .Labels "io.link42.verify"}}' "$TEST_VOLUME")" == "$run_id" ]]
}

cleanup_verify() {
  local failed=0
  if [[ "$created_container" == 1 ]]; then
    if [[ "$(docker inspect --type=container --format '{{index .Config.Labels "io.link42.verify"}}' "$TEST_CONTAINER")" == "$run_id" ]] &&
       docker rm -f "$TEST_CONTAINER" >/dev/null; then
      created_container=0
    else
      echo 'could not safely remove verification container' >&2
      failed=1
    fi
  fi
  if [[ "$created_volume" == 1 ]]; then
    if owns_test_volume && docker volume rm "$TEST_VOLUME" >/dev/null; then
      created_volume=0
    else
      echo 'could not safely remove verification volume' >&2
      failed=1
    fi
  fi
  return "$failed"
}

if [[ "$LOCAL_VERIFY" == 1 ]]; then
  link42_log 'verifying unprivileged startup with an empty runtime volume'
  [[ "$(docker image inspect --format '{{.Config.User}}' "$image_id")" == "10001:10001" ]] || {
    echo 'controller must run as 10001:10001' >&2
    exit 1
  }
  run_id="$("$PYTHON_BIN" -c 'import secrets; print(secrets.token_hex(16))')"
  TEST_CONTAINER="${TEST_CONTAINER:-link42-publish-test}-$run_id"
  TEST_VOLUME="${TEST_VOLUME:-link42-publish-test-runtime}-$run_id"
  for name in "$TEST_CONTAINER" "$TEST_VOLUME"; do
    [[ "$name" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$ ]] || { echo 'invalid test resource name' >&2; exit 1; }
  done
  created_volume=0
  created_container=0
  trap cleanup_verify EXIT
  docker volume create --label "io.link42.verify=$run_id" "$TEST_VOLUME" >/dev/null
  created_volume=1
  owns_test_volume || { echo 'unrecognized verification volume' >&2; exit 1; }

  # Keep volume-nocopy for both containers. Only the temporary mount root is
  # chowned. The application must create config and data by itself.
  mount="type=volume,source=$TEST_VOLUME,target=/link42,volume-nocopy"
  docker run --rm --user 0:0 --network none --read-only --cap-drop ALL --cap-add CHOWN \
    --security-opt no-new-privileges --mount "$mount" --entrypoint /bin/sh "$image_id" -ec '
      contents="$(ls -A /link42)"
      test -z "$contents"
      chmod 0700 /link42
      chown 10001:10001 /link42
    '
  container_id="$(docker create --name "$TEST_CONTAINER" --label "io.link42.verify=$run_id" \
    --read-only --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m,mode=1777 \
    --cap-drop ALL --security-opt no-new-privileges --mount "$mount" \
    -p 127.0.0.1::8000 "$image_id")"
  created_container=1
  [[ "$container_id" =~ ^[0-9a-f]{64}$ ]] || { echo 'missing verification container ID' >&2; exit 1; }
  TEST_CONTAINER="$container_id"
  docker start "$TEST_CONTAINER" >/dev/null
  address="$(docker port "$TEST_CONTAINER" 8000/tcp)"
  [[ "$address" =~ ^127\.0\.0\.1:[0-9]+$ ]] || { echo 'unexpected verification address' >&2; exit 1; }
  ready=0
  for _ in {1..30}; do
    if curl --disable --noproxy '*' -fs --connect-timeout 2 --max-time 5 -o /dev/null "http://$address/api/ready"; then
      ready=1
      break
    fi
    sleep 1
  done
  [[ "$ready" == 1 ]] || { echo 'controller did not become ready' >&2; exit 1; }

  # Password and bearer token never enter shell variables, command arguments,
  # environment variables, files on the build host or verification logs.
  version="$(link42_agent_version)"
  docker exec "$TEST_CONTAINER" cat /link42/config/initial-admin-password \
    | "$PYTHON_BIN" scripts/controller/verify-downloads.py "http://$address" "$version" \
        --local-release dist/controller-agent-releases
  cleanup_verify
  trap - EXIT
fi

if [[ "$VERIFY_ONLY" == 1 ]]; then
  link42_log "verified local image $IMAGE_NAME"
  exit 0
fi

[[ "$(docker image inspect --format '{{.Id}}' "$IMAGE_NAME")" == "$image_id" ]] || {
  echo 'local image tag changed during verification' >&2
  exit 1
}
link42_log "pushing $IMAGE_NAME"
docker push "$IMAGE_NAME"
digest="$(link42_registry_digest "$IMAGE_NAME")"
if [[ "$PUSH_LATEST" == 1 && "$IMAGE_TAG" != latest ]]; then
  link42_log "pushing $IMAGE_REPO:latest"
  docker tag "$image_id" "$IMAGE_REPO:latest"
  docker push "$IMAGE_REPO:latest"
  latest_digest="$(link42_registry_digest "$IMAGE_REPO:latest")"
  [[ "$digest" == "$latest_digest" ]] || { echo 'registry digests differ' >&2; exit 1; }
fi
printf 'Published %s (%s@%s)\n' "$IMAGE_NAME" "$IMAGE_REPO" "$digest"
