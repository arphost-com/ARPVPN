#!/usr/bin/env bash
# Emergency production rollback, played by hand on the main pipeline of the
# commit to go back to. Builds that commit on docker03 under the image name
# production already runs (arpvpn:local for an install made with up.sh) and
# recreates ARPVPN and its updater from it. Nothing comes from a registry;
# only the public base images in the Dockerfile are downloaded. The checkout in
# the deployment path is left as it is.
set -euo pipefail

required=(
  ARPVPN_DEPLOY_PATH
  ARPVPN_DATA_FOLDER
  ARPVPN_CONTAINER_NAME
  ARPVPN_COMPOSE_PROJECT
  CI_PROJECT_DIR
)
for name in "${required[@]}"; do
  if [[ -z "${!name:-}" ]]; then
    echo "Missing required rollback variable: $name" >&2
    exit 1
  fi
done

deploy_user="debian"
env_file_name="${ARPVPN_ENV_FILE:-.env}"
if [[ ! "$env_file_name" =~ ^[A-Za-z0-9._-]+$ ]] || [[ "$env_file_name" == "." ]] || [[ "$env_file_name" == ".." ]]; then
  echo "ARPVPN_ENV_FILE must be a plain file name." >&2
  exit 1
fi
if [[ ! "$ARPVPN_COMPOSE_PROJECT" =~ ^[a-z0-9][a-z0-9_-]*$ ]]; then
  echo "Invalid Docker Compose project name." >&2
  exit 1
fi
deploy_path="$(realpath -m -- "$ARPVPN_DEPLOY_PATH")"
case "$deploy_path" in
  /home/*/docker/* | /srv/* | /opt/*) ;;
  *)
    echo "Deployment path is outside the allowed host prefixes." >&2
    exit 1
    ;;
esac
env_path="$deploy_path/$env_file_name"
if ! sudo -n -u "$deploy_user" test -f "$env_path"; then
  echo "Production env file not found: $env_path" >&2
  exit 1
fi

work="$(mktemp -d /tmp/arpvpn-rollback.XXXXXX)"
trap 'rm -rf -- "$work"' EXIT
git -C "$CI_PROJECT_DIR" archive --format=tar HEAD | tar -x -C "$work"
chmod -R a+rX "$work"
compose_file="$work/docker/docker-compose.yaml"
release_version="$(sed -n "s/^release = '\(.*\)'\$/\1/p" "$work/arpvpn/__version__.py")"

compose() {
  sudo -n -u "$deploy_user" docker compose -p "$ARPVPN_COMPOSE_PROJECT" \
    -f "$compose_file" --project-directory "$deploy_path" --env-file "$env_path" "$@"
}

image="$(compose config --images | sort -u)"
if [[ "$(wc -l <<<"$image")" != "1" ]] || [[ ! "$image" =~ ^[a-z0-9][a-z0-9._-]*:[A-Za-z0-9._-]+$ ]]; then
  echo "Production must run a locally built image (like arpvpn:local), not '${image//$'\n'/ }'." >&2
  exit 1
fi

echo "Rebuilding ${CI_COMMIT_SHORT_SHA:-this commit} (${release_version:-unknown version}) on this host as $image."
# Build from the extracted commit. --project-directory would point the build
# context at the deployment path, so the build runs without it.
sudo -n -u "$deploy_user" docker compose -p "$ARPVPN_COMPOSE_PROJECT" \
  -f "$compose_file" --env-file "$env_path" build --pull arpvpn
compose up -d --no-build --pull never --force-recreate arpvpn arpvpn-updater

ARPVPN_DEPLOY_PATH="$deploy_path" \
ARPVPN_DEPLOY_IMAGE="$image" \
ARPVPN_RELEASE_VERSION="$release_version" \
  "$CI_PROJECT_DIR/scripts/ci/smoke_local.sh"

# The image the rollback replaced is untagged now. Production keeps tagged and
# in-use images; only dangling images and build cache go.
sudo -n -u "$deploy_user" docker image prune -f >/dev/null 2>&1 || true
sudo -n -u "$deploy_user" docker builder prune -f >/dev/null 2>&1 || true
echo "Production now runs ${release_version:-this commit} built from ${CI_COMMIT_SHA:-HEAD}."
