#!/usr/bin/env bash
set -euo pipefail

required=(
  ARPVPN_DEPLOY_PATH
  ARPVPN_DATA_FOLDER
  ARPVPN_DEPLOY_IMAGE
  ARPVPN_CONTAINER_NAME
  ARPVPN_COMPOSE_PROJECT
  ARPVPN_EXPECTED_IMAGE_ID
  CI_PROJECT_DIR
)
for name in "${required[@]}"; do
  if [[ -z "${!name:-}" ]]; then
    echo "Missing required deployment variable: $name" >&2
    exit 1
  fi
done

deploy_user="debian"
service_name="${ARPVPN_SERVICE_NAME:-arpvpn}"
env_file_name="${ARPVPN_ENV_FILE:-.env}"
runtime_uid="${ARPVPN_RUNTIME_UID:-1000}"
runtime_gid="${ARPVPN_RUNTIME_GID:-1000}"

if [[ ! "$env_file_name" =~ ^[A-Za-z0-9._-]+$ ]] || [[ "$env_file_name" == "." ]] || [[ "$env_file_name" == ".." ]]; then
  echo "ARPVPN_ENV_FILE must be a plain file name." >&2
  exit 1
fi
if [[ ! "$service_name" =~ ^[A-Za-z0-9._-]+$ ]] || [[ ! "$ARPVPN_CONTAINER_NAME" =~ ^[A-Za-z0-9._-]+$ ]]; then
  echo "Invalid service or container name." >&2
  exit 1
fi
if [[ ! "$ARPVPN_COMPOSE_PROJECT" =~ ^[a-z0-9][a-z0-9_-]*$ ]]; then
  echo "Invalid Docker Compose project name." >&2
  exit 1
fi
if [[ ! "$runtime_uid" =~ ^[0-9]+$ ]] || [[ ! "$runtime_gid" =~ ^[0-9]+$ ]]; then
  echo "Runtime UID and GID must be numeric." >&2
  exit 1
fi

deploy_path="$(realpath -m -- "$ARPVPN_DEPLOY_PATH")"
data_folder="$(realpath -m -- "$ARPVPN_DATA_FOLDER")"
case "$deploy_path" in
  /home/*/docker/* | /srv/* | /opt/*) ;;
  *)
    echo "Deployment path is outside the allowed host prefixes." >&2
    exit 1
    ;;
esac
case "$data_folder/" in
  "$deploy_path"/*) ;;
  *)
    echo "Data folder must be contained by the deployment path." >&2
    exit 1
    ;;
esac
if [[ "$deploy_path" == "/" || "$data_folder" == "/" || "$deploy_path" == "$data_folder" ]]; then
  echo "Refusing an unsafe deployment or data path." >&2
  exit 1
fi

# Images are built on this host by the pipeline and never come from a registry.
# The tag names the pipeline; the image ID recorded at build time proves the
# tag still points at the image that pipeline built and scanned.
if [[ ! "$ARPVPN_DEPLOY_IMAGE" =~ ^arpvpn-ci:[A-Za-z0-9._-]+$ ]]; then
  echo "Deployment image must be a pipeline image built on this host (arpvpn-ci:<tag>)." >&2
  exit 1
fi
if [[ ! "$ARPVPN_EXPECTED_IMAGE_ID" =~ ^sha256:[0-9a-f]{64}$ ]]; then
  echo "The expected image ID must be a sha256 image ID." >&2
  exit 1
fi

for port_name in ARPVPN_HTTP_PORT ARPVPN_HTTPS_PORT; do
  port_value="${!port_name:-}"
  if [[ -n "$port_value" ]] && { [[ ! "$port_value" =~ ^[0-9]+$ ]] || (( port_value < 1 || port_value > 65535 )); }; then
    echo "$port_name must be a valid TCP port." >&2
    exit 1
  fi
done

deploy_uid="$(id -u "$deploy_user")"
deploy_gid="$(id -g "$deploy_user")"
sudo -n install -d -o "$deploy_uid" -g "$deploy_gid" -m 2770 "$deploy_path"
sudo -n install -d -o "$runtime_uid" -g "$runtime_gid" -m 2770 "$data_folder"
sudo -n install -o "$deploy_uid" -g "$deploy_gid" -m 0660 \
  "$CI_PROJECT_DIR/docker/docker-compose.yaml" "$deploy_path/docker-compose.yaml"
sudo -n install -o "$deploy_uid" -g "$deploy_gid" -m 0750 \
  "$CI_PROJECT_DIR/docker/up.sh" "$deploy_path/up.sh"
sudo -n install -o "$deploy_uid" -g "$deploy_gid" -m 0750 \
  "$CI_PROJECT_DIR/scripts/ci/update_env.py" "$deploy_path/update_env.py"

env_path="$deploy_path/$env_file_name"
assignments=(
  "ARPVPN_IMAGE=$ARPVPN_DEPLOY_IMAGE"
  "ARPVPN_RUNTIME_USER=arpvpn"
  "ARPVPN_UID=$runtime_uid"
  "ARPVPN_GID=$runtime_gid"
  "ARPVPN_CONTAINER_NAME=$ARPVPN_CONTAINER_NAME"
  "DATA_FOLDER=$data_folder"
)
[[ -n "${ARPVPN_COOKIE_SUFFIX:-}" ]] && assignments+=("ARPVPN_COOKIE_SUFFIX=$ARPVPN_COOKIE_SUFFIX")
[[ -n "${ARPVPN_HTTP_PORT:-}" ]] && assignments+=("ARPVPN_HTTP_PORT=$ARPVPN_HTTP_PORT")
[[ -n "${ARPVPN_HTTPS_PORT:-}" ]] && assignments+=("ARPVPN_HTTPS_PORT=$ARPVPN_HTTPS_PORT")

previous_image=""
if sudo -n -u "$deploy_user" test -f "$env_path"; then
  previous_image="$(sudo -n -u "$deploy_user" awk -F= '$1 == "ARPVPN_IMAGE" { value=$0; sub(/^[^=]*=/, "", value) } END { print value }' "$env_path")"
fi
sudo -n -u "$deploy_user" python3 "$deploy_path/update_env.py" "$env_path" "${assignments[@]}"
sudo -n find "$data_folder" -type d -exec chmod 2770 {} +
sudo -n find "$data_folder" -type f -exec chmod 0660 {} +
sudo -n chown -R "$runtime_uid:$runtime_gid" "$data_folder"

observed_image_id="$(sudo -n -u "$deploy_user" docker image inspect --format '{{.Id}}' "$ARPVPN_DEPLOY_IMAGE" 2>/dev/null || true)"
if [[ "$observed_image_id" != "$ARPVPN_EXPECTED_IMAGE_ID" ]]; then
  echo "$ARPVPN_DEPLOY_IMAGE on this host is not the image this pipeline built and scanned." >&2
  exit 1
fi
services=("$service_name")
# Production updates itself from Settings > Updates, which needs the updater
# container next to ARPVPN. docker02 validation leaves it off.
if [[ "${ARPVPN_START_UPDATER:-0}" == "1" ]]; then
  services+=("${ARPVPN_UPDATER_SERVICE_NAME:-arpvpn-updater}")
fi
sudo -n -u "$deploy_user" \
  docker compose -p "$ARPVPN_COMPOSE_PROJECT" -f "$deploy_path/docker-compose.yaml" \
  --env-file "$env_path" up -d --no-build --pull never --force-recreate "${services[@]}"

if [[ -n "${ARPVPN_DEPLOY_RESULT_FILE:-}" ]]; then
  case "$(realpath -m -- "$ARPVPN_DEPLOY_RESULT_FILE")" in
    "$CI_PROJECT_DIR"/*) ;;
    *)
      echo "Deployment result file must be inside CI_PROJECT_DIR." >&2
      exit 1
      ;;
  esac
  {
    printf 'ARPVPN_PREVIOUS_IMAGE=%s\n' "$previous_image"
    printf 'ARPVPN_DEPLOYED_IMAGE=%s\n' "$ARPVPN_DEPLOY_IMAGE"
  } > "$ARPVPN_DEPLOY_RESULT_FILE"
fi

echo "Started $ARPVPN_CONTAINER_NAME with $ARPVPN_DEPLOY_IMAGE ($ARPVPN_EXPECTED_IMAGE_ID)."
