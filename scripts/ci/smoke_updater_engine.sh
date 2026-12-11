#!/usr/bin/env bash
# Runs the updater from the built image against a throwaway Docker engine that
# uses the containerd image store, like docker03. The engine runs in its own
# privileged container with its own storage, so nothing it builds or runs
# touches docker02's own Docker. Everything is removed afterwards, the engine
# image included, so it does not stay on the dev box.
set -euo pipefail

: "${ARPVPN_DEPLOY_IMAGE:?}"
: "${CI_PROJECT_DIR:?}"

name="arpvpn-engine-${CI_JOB_ID:-manual}"
volume="$name-sock"
engine_image="${ARPVPN_ENGINE_TEST_IMAGE:-docker:29-dind}"

cleanup() {
  docker rm -f -v "$name" >/dev/null 2>&1 || true
  docker volume rm "$volume" >/dev/null 2>&1 || true
  docker image rm "$engine_image" >/dev/null 2>&1 || true
}
trap cleanup EXIT

docker volume create "$volume" >/dev/null
docker run -d --privileged --name "$name" -e DOCKER_TLS_CERTDIR= -v "$volume:/sock" \
  --entrypoint sh "$engine_image" -c '
    mkdir -p /etc/docker
    echo "{\"features\": {\"containerd-snapshotter\": true}}" > /etc/docker/daemon.json
    exec dockerd-entrypoint.sh dockerd --host=unix:///sock/docker.sock' >/dev/null

if ! docker run --rm --user 0:0 -v "$volume:/sock" -v "$CI_PROJECT_DIR/scripts/ci:/ci:ro" \
    --entrypoint /var/www/arpvpn/venv/bin/python "$ARPVPN_DEPLOY_IMAGE" /ci/updater_engine_check.py; then
  echo "--- test engine log" >&2
  docker logs --tail 40 "$name" >&2 || true
  exit 1
fi
