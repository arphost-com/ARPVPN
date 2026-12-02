#!/usr/bin/env bash
# Starts the deployed image once more with empty data, the way a first install
# does, and checks that it serves HTTPS with a self-signed certificate and that
# plain HTTP redirects there. The staging deployment keeps its data between
# pipelines, so it never exercises this path. Uses the image that is already
# pulled for staging and removes the throwaway container whatever happens.
set -euo pipefail

if [[ -z "${ARPVPN_DEPLOY_IMAGE:-}" ]]; then
  echo "Missing required smoke-test variable: ARPVPN_DEPLOY_IMAGE" >&2
  exit 1
fi

deploy_user="debian"
name="arpvpn-firstrun-${CI_JOB_ID:-manual}"
http_port="${ARPVPN_FIRSTRUN_HTTP_PORT:-19185}"
https_port="${ARPVPN_FIRSTRUN_HTTPS_PORT:-19186}"

dock() {
  sudo -n -u "$deploy_user" docker "$@"
}

cleanup() {
  dock rm -f "$name" >/dev/null 2>&1 || true
}

fail() {
  echo "$1" >&2
  dock logs --tail 80 "$name" >&2 || true
  exit 1
}

trap cleanup EXIT
cleanup

# Bridge networking with loopback-only published ports, so the check never
# touches the staging listeners or the host's own ports.
dock run -d --name "$name" \
  -p "127.0.0.1:${http_port}:8085" \
  -p "127.0.0.1:${https_port}:8086" \
  "$ARPVPN_DEPLOY_IMAGE" >/dev/null

serving=""
for _attempt in $(seq 1 40); do
  if curl --silent --insecure --max-time 5 --output /dev/null "https://127.0.0.1:${https_port}/"; then
    serving=1
    break
  fi
  sleep 3
done
[[ -n "$serving" ]] || fail "A fresh install did not start serving HTTPS."

location="$(curl --silent --max-time 5 --output /dev/null --write-out '%{redirect_url}' \
  "http://127.0.0.1:${http_port}/login")"
case "$location" in
  https://*:8086/login) ;;
  *) fail "Plain HTTP on a fresh install did not redirect to HTTPS (got '${location}')." ;;
esac

if command -v openssl >/dev/null 2>&1; then
  san="$(openssl s_client -connect "127.0.0.1:${https_port}" </dev/null 2>/dev/null \
    | openssl x509 -noout -ext subjectAltName 2>/dev/null || true)"
  grep -q "IP Address:" <<<"$san" \
    || fail "The self-signed certificate has no IP subject alternative name: ${san:-none}"
else
  echo "openssl is not installed here; skipping the certificate name check."
fi

echo "Fresh install smoke test passed: HTTPS with a self-signed certificate, HTTP redirects to ${location}."
