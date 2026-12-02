#!/usr/bin/env bash
# Purge unused Docker images and build cache on the CI host after a deploy.
#
# Runs once the new ARPVPN container is healthy. That container keeps its own
# image; the previous staging image and anything else unused goes, and any
# older build is rebuilt from its commit when needed. Volumes and stopped
# containers are never touched. Cleanup is best effort and never fails the
# calling job.
set -uo pipefail

report() {
  echo "== Disk usage $1 cleanup"
  df -h / 2>/dev/null | tail -n 1
  docker system df 2>/dev/null || true
}

report before
# Images are only built here, never pulled back from a registry, so an image a
# parallel branch or merge request pipeline built for its scan must survive.
# Those are minutes old; anything unused and older than two hours goes.
docker image prune -a -f --filter "until=2h" 2>/dev/null | tail -n 1 || echo "Image prune failed; continuing." >&2
docker builder prune -a -f 2>/dev/null | tail -n 1 || echo "Build cache prune failed; continuing." >&2
report after
exit 0
