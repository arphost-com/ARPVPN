"""Run the ARPVPN updater for real against a Docker engine using the containerd
image store, the default for new Docker 29 installs and what docker03 runs.

docker02 uses the older overlay2 store, which hid two updater bugs that only
showed up on docker03 ("no active sessions", and the running image being
forgotten once the build moved its name). smoke_updater_engine.sh starts a
throwaway engine and runs this inside the built ARPVPN image.
"""
import io
import json
import os
import sys
import tarfile
import tempfile
import time

sys.path.insert(0, "/var/www/arpvpn")

from arpvpn.updater.core import Updater  # noqa: E402
from arpvpn.updater.docker_api import DockerClient, DockerError  # noqa: E402

BASE = "busybox:1.37"
IMAGE = "arpvpn:local"
BACKUP = "arpvpn:local-pre-update"
RELEASES = tempfile.mkdtemp(prefix="releases-")
docker = DockerClient(os.environ.get("ENGINE_SOCKET", "/sock/docker.sock"), timeout=300)


def check(condition, message):
    if not condition:
        raise SystemExit(f"FAILED: {message}")


def step(message):
    print(f"-- {message}", flush=True)


def dockerfile(label, healthy=True):
    check = "true" if healthy else "false"
    return (f"FROM {BASE}\nRUN echo {label} > /release\n"
            f"HEALTHCHECK --interval=1s --timeout=2s --retries=2 CMD {check}\n"
            'CMD ["sleep", "3600"]\n')


def write_release(tag, healthy=True):
    data = dockerfile(tag, healthy).encode()
    path = os.path.join(RELEASES, f"{tag}.tar.gz")
    with tarfile.open(path, "w:gz") as archive:
        info = tarfile.TarInfo(f"ARPVPN-{tag[1:]}/docker/Dockerfile")
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))


def build_directly(label):
    """Build and name an image the way "docker compose build" would, outside the updater."""
    context = os.path.join(RELEASES, f"direct-{label}.tar")
    data = dockerfile(label).encode()
    with tarfile.open(context, "w") as archive:
        info = tarfile.TarInfo("docker/Dockerfile")
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))
    for message in docker.build_image(context, IMAGE, "docker/Dockerfile", {}):
        check(not message.get("error"), message)


def image_id(ref):
    try:
        return docker.inspect_image(ref)["Id"]
    except DockerError as exc:
        if exc.status == 404:
            return None
        raise


def wait_for_engine():
    for _ in range(60):
        try:
            return docker._call("GET", "/info")
        except (OSError, DockerError):
            time.sleep(1)
    raise SystemExit("The test Docker engine did not start.")


def wait_healthy(name):
    for _ in range(60):
        state = docker.inspect_container(name)["State"]
        if (state.get("Health") or {}).get("Status") == "healthy":
            return
        time.sleep(1)
    raise SystemExit(f"{name} did not become healthy.")


def update(updater, tag):
    request = {"id": tag, "tag": tag, "requested_by": "pipeline"}
    ok = updater.run_request(request)
    with open(os.path.join(updater.state_dir, "status.json"), encoding="utf-8") as handle:
        return ok, json.load(handle)


info = wait_for_engine()
driver = dict(tuple(pair) for pair in info.get("DriverStatus") or [] if len(pair) == 2)
check(driver.get("driver-type") == "io.containerd.snapshotter.v1", f"engine is not using the containerd store: {info.get('DriverStatus')}")
step(f"engine {info.get('ServerVersion')} with the containerd image store")

for message in docker.pull_image(BASE):
    check(not message.get("error"), message)
build_directly("v9.0.0")
docker.create_container("arpvpn", {"Image": IMAGE, "Labels": {"com.docker.compose.service": "arpvpn"}})
docker.start_container("arpvpn")
wait_healthy("arpvpn")
first = image_id(IMAGE)

updater = Updater(tempfile.mkdtemp(prefix="data-"), "arpvpn", docker,
                  tarball_url=f"file://{RELEASES}/{{tag}}.tar.gz", sleep=time.sleep)

step("update to a healthy release")
write_release("v9.0.1")
ok, status = update(updater, "v9.0.1")
check(ok, status)
second = image_id(IMAGE)
check(second and second != first, "second and second != first")
check(docker.inspect_container("arpvpn")["Image"] == second, "docker.inspect_container('arpvpn')['Image'] == second")
check(image_id(BACKUP) is None, "the backup name was left behind")

step("update to a release that never becomes healthy, which must roll back")
write_release("v9.0.2", healthy=False)
ok, status = update(updater, "v9.0.2")
check(not ok and "restored" in status["message"], status)
container = docker.inspect_container("arpvpn")
check(container["Image"] == second and container["State"]["Running"], container["State"])
check(image_id(IMAGE) == second, "the image name still points at the failed build")
check(image_id(BACKUP) is None, "the backup name was left behind")
wait_healthy("arpvpn")

step("an install whose running image Docker already forgot, like docker03 on 2026-12-11")
build_directly("v9.0.3")
check(image_id(second) is None, "the store kept the running image after its name moved; the test proves nothing")
write_release("v9.0.4")
ok, status = update(updater, "v9.0.4")
check(not ok and "docker/up.sh" in status["message"], status)
check(docker.inspect_container("arpvpn")["State"]["Running"], "docker.inspect_container('arpvpn')['State']['Running']")

print("Updater engine test passed: update, rollback and a forgotten running image on the containerd image store.")
