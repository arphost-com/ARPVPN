import base64
import io
import json
import os
import shutil
import sys
import tarfile
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from arpvpn.common.properties import global_properties  # noqa: E402
from arpvpn.core.managers import updates as updates_module  # noqa: E402
from arpvpn.core.managers.updates import (  # noqa: E402
    UpdateError,
    UpdateManager,
    changelog_sections,
    newest_release_tag,
    parse_tag_refs,
)
from arpvpn.updater.core import Updater  # noqa: E402
from arpvpn.updater.docker_api import DockerError  # noqa: E402

CHANGELOG = """Changelog
=========

3.2.0
-----

* Big feature.

3.1.0
-----

* Update tab.

3.0.8
-----

* Docs.
"""


# ---------------------------------------------------------------------------
# Web side
# ---------------------------------------------------------------------------

def test_newest_release_tag_ignores_non_release_tags():
    assert newest_release_tag(["v3.0.8", "v3.10.0", "v3.9.9", "latest", "v4.0.0-rc1"]) == "v3.10.0"
    assert newest_release_tag(["main", "test"]) is None


def test_changelog_sections_between_versions_newest_first():
    sections = changelog_sections(CHANGELOG, "3.0.8", "3.2.0")
    assert [item["version"] for item in sections] == ["3.2.0", "3.1.0"]
    assert sections[1]["notes"] == "* Update tab."


def pkt(line):
    data = line.encode()
    return f"{len(data) + 4:04x}".encode() + data


ADVERTISEMENT = (pkt("# service=git-upload-pack\n") + b"0000"
                 + pkt("b6daec2a3069be5ab4062ee42959f8e6c1a89bf0 HEAD\0multi_ack side-band-64k\n")
                 + pkt("b6daec2a3069be5ab4062ee42959f8e6c1a89bf0 refs/heads/main\n")
                 + pkt("1111111111111111111111111111111111111111 refs/tags/v3.0.8\n")
                 + pkt("2222222222222222222222222222222222222222 refs/tags/v3.1.0\n")
                 + pkt("3333333333333333333333333333333333333333 refs/tags/v3.1.0^{}\n")
                 + pkt("4444444444444444444444444444444444444444 refs/tags/nightly\n")
                 + b"0000")


def test_parse_tag_refs_reads_git_advertisement():
    assert parse_tag_refs(ADVERTISEMENT) == ["v3.0.8", "v3.1.0", "nightly"]


class FakeResponse:
    def __init__(self, payload=None, text="", content=b""):
        self._payload = payload
        self.text = text
        self.content = content

    def json(self):
        return self._payload

    def raise_for_status(self):
        return None


@pytest.fixture
def manager(tmp_path, monkeypatch):
    monkeypatch.setattr(global_properties, "workdir", str(tmp_path))
    monkeypatch.setattr(updates_module, "current_release", "3.0.8")

    def fake_get(url):
        if "info/refs" in url:
            return FakeResponse(content=ADVERTISEMENT)
        return FakeResponse(text=CHANGELOG)

    mgr = UpdateManager()
    monkeypatch.setattr(mgr, "_http_get", fake_get)
    return mgr


def write_heartbeat(tmp_path, mode="ready", age=0):
    state_dir = tmp_path / ".updater"
    state_dir.mkdir(exist_ok=True)
    (state_dir / "heartbeat.json").write_text(json.dumps({"ts": time.time() - age, "mode": mode, "detail": ""}))


def test_status_reports_available_update_and_changes(manager, tmp_path):
    write_heartbeat(tmp_path)
    status = manager.status()
    assert status["latest_tag"] == "v3.1.0"
    assert status["update_available"] is True
    assert [item["version"] for item in status["changes"]] == ["3.1.0"]
    assert status["can_update"] is True


def write_job(tmp_path, **status):
    state_dir = tmp_path / ".updater"
    state_dir.mkdir(exist_ok=True)
    (state_dir / "status.json").write_text(json.dumps(status))
    (state_dir / "update.log").write_text("old log line\n")


def test_failure_from_an_older_install_is_not_shown_after_a_manual_update(manager, tmp_path):
    # docker03: a 3.2.7 -> 3.2.8 update failed, then 3.2.9 went in by hand.
    write_heartbeat(tmp_path)
    write_job(tmp_path, state="failed", step="done", from_version="2.9.0", target_tag="v3.0.0",
              finished_at="2026-12-11T14:09:03Z", message="Unexpected failure: Docker API 404")
    job = manager.status()["job"]
    assert job["state"] == "idle"
    assert job["log"] == ""
    assert "message" not in job
    assert job["previous"]["state"] == "failed"
    assert manager.status()["can_update"] is True


def test_failure_on_the_running_version_is_still_shown(manager, tmp_path):
    write_heartbeat(tmp_path)
    write_job(tmp_path, state="failed", step="done", from_version="3.0.8", target_tag="v3.1.0",
              message="Build failed")
    job = manager.status()["job"]
    assert job["state"] == "failed"
    assert job["message"] == "Build failed"
    assert "old log line" in job["log"]


def test_success_into_the_running_version_is_still_shown(manager, tmp_path):
    write_job(tmp_path, state="success", step="done", from_version="3.0.7", target_tag="v3.0.8",
              message="Updated")
    assert manager.job_state()["state"] == "success"


def test_success_into_another_version_is_hidden(manager, tmp_path):
    write_job(tmp_path, state="success", step="done", from_version="3.0.5", target_tag="v3.0.6",
              message="Updated")
    assert manager.job_state()["state"] == "idle"


def test_running_job_is_never_hidden(manager, tmp_path):
    write_job(tmp_path, state="running", step="building", from_version="2.0.0", target_tag="v2.1.0")
    assert manager.job_state()["state"] == "running"


def test_request_update_writes_request_file(manager, tmp_path):
    write_heartbeat(tmp_path)
    request = manager.request_update("v3.1.0", requested_by="admin")
    stored = json.loads((tmp_path / ".update-request.json").read_text())
    assert stored["tag"] == "v3.1.0" and stored["id"] == request["id"]
    with pytest.raises(UpdateError):
        manager.request_update("v3.1.0", requested_by="admin")  # already pending


@pytest.mark.parametrize("tag", ["main", "v3.1.0; rm -rf /", "v3.0.9", "../v3.1.0"])
def test_request_update_rejects_anything_but_newest_release(manager, tmp_path, tag):
    write_heartbeat(tmp_path)
    with pytest.raises(UpdateError):
        manager.request_update(tag, requested_by="admin")
    assert not (tmp_path / ".update-request.json").exists()


def test_request_update_requires_live_ready_updater(manager, tmp_path):
    with pytest.raises(UpdateError, match="not running"):
        manager.request_update("v3.1.0", requested_by="admin")
    write_heartbeat(tmp_path, age=600)
    with pytest.raises(UpdateError, match="not running"):
        manager.request_update("v3.1.0", requested_by="admin")
    write_heartbeat(tmp_path, mode="managed")
    with pytest.raises(UpdateError):
        manager.request_update("v3.1.0", requested_by="admin")


def test_check_failure_is_reported_not_raised(tmp_path, monkeypatch):
    monkeypatch.setattr(global_properties, "workdir", str(tmp_path))
    mgr = UpdateManager()

    def broken(url):
        raise updates_module.requests.ConnectionError("offline")

    monkeypatch.setattr(mgr, "_http_get", broken)
    status = mgr.status()
    assert status["update_available"] is False
    assert "offline" in status["check_error"]


# ---------------------------------------------------------------------------
# Updater side
# ---------------------------------------------------------------------------

def release_tarball(extra_members=None, dockerfile=b"FROM scratch\n"):
    buffer = io.BytesIO()
    # Like a GitHub archive: a global pax header carrying the commit id.
    with tarfile.open(fileobj=buffer, mode="w:gz", format=tarfile.PAX_FORMAT,
                      pax_headers={"comment": "0123456789abcdef0123456789abcdef01234567"}) as archive:
        for name, content in [("ARPVPN-3.1.0/docker/Dockerfile", dockerfile),
                              ("ARPVPN-3.1.0/arpvpn/__init__.py", b"")] + list(extra_members or []):
            info = tarfile.TarInfo(name)
            info.size = len(content)
            archive.addfile(info, io.BytesIO(content))
    return buffer.getvalue()


class FakeOpener:
    def __init__(self, data):
        self.data = data
        self.urls = []

    def __call__(self, url, timeout=None):
        self.urls.append(url)
        data = self.data

        class _Response(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        return _Response(data)


class FakeDocker:
    OLD_CONFIG = {"Env": ["PATH=/x"], "Cmd": ["/bin/bash", "/entrypoint.sh"], "User": "arpvpn",
                  "Labels": {"com.docker.compose.service": "arpvpn"}}

    def __init__(self, healthy=True, image="arpvpn:local", build_error=False, pull_error=None, running_image="sha256:old"):
        # Like Docker's containerd image store: an image that loses its last
        # name is forgotten, even while a container still runs it.
        self.images = {"sha256:old": {"Id": "sha256:old", "Config": dict(self.OLD_CONFIG)}}
        self.tags = {image: "sha256:old"} if "/" not in image else {}
        self.healthy = healthy
        self.build_error = build_error
        self.pull_error = pull_error
        self.calls = []
        self.containers = {
            "arpvpn": {
                "Image": running_image,
                "Config": {"Image": image, "Env": ["PATH=/x", "ARPVPN_HTTP_PORT=8085"], "Cmd": ["/bin/bash", "-lc", "x"],
                           "User": "arpvpn", "Labels": {"com.docker.compose.service": "arpvpn",
                                                                       "com.docker.compose.image": "sha256:old"}},
                "HostConfig": {"NetworkMode": "host", "Binds": ["/srv/data:/data"]},
                "NetworkSettings": {"Networks": {"host": {}}},
                "State": {"Running": True, "Health": {"Status": "healthy"}},
            }
        }
        self.created_spec = None

    def pull_image(self, reference):
        self.calls.append(("pull", reference))
        yield {"status": f"Pulling from {reference}"}
        if self.pull_error:
            yield {"error": self.pull_error, "errorDetail": {"message": self.pull_error}}
            return
        yield {"status": f"Status: Downloaded newer image for {reference}"}

    def inspect_container(self, name):
        if name not in self.containers:
            raise DockerError(404, "no such container")
        return self.containers[name]

    def _forget_unnamed(self, image_id):
        if image_id and image_id not in self.tags.values():
            self.images.pop(image_id, None)

    def _set_tag(self, name, image_id):
        previous = self.tags.get(name)
        self.tags[name] = image_id
        if previous and previous != image_id:
            self._forget_unnamed(previous)

    def inspect_image(self, ref):
        image_id = self.tags.get(ref, ref)
        if image_id not in self.images:
            raise DockerError(404, f"No such image: {ref}")
        return self.images[image_id]

    def build_image(self, context, tag, dockerfile, buildargs):
        self.calls.append(("build", tag, dockerfile, dict(buildargs)))
        with tarfile.open(context) as archive:
            self.context_names = archive.getnames()
        trace = base64.b64encode(b"\x12\x26[1/2] FROM docker.io/library/python:3.14\x00\x10[2/2] RUN install.sh").decode()
        yield {"id": "moby.buildkit.trace", "aux": trace}
        if self.build_error:
            yield {"error": "process did not complete successfully", "errorDetail": {"message": "process did not complete successfully"}}
            return
        self.images["sha256:new"] = {"Id": "sha256:new", "Config": {}}
        self._set_tag(tag, "sha256:new")
        yield {"id": "moby.image.id", "aux": {"ID": "sha256:new"}}

    def stop_container(self, name, timeout_seconds=30):
        self.calls.append(("stop", name))
        self.containers[name]["State"] = {"Running": False, "Status": "exited"}

    def rename_container(self, name, new_name):
        self.calls.append(("rename", name, new_name))
        self.containers[new_name] = self.containers.pop(name)

    def create_container(self, name, spec):
        self.calls.append(("create", name))
        self.created_spec = spec
        health = "healthy" if self.healthy else "unhealthy"
        self.containers[name] = {"Image": "sha256:new", "Config": spec, "State": {"Running": True, "Health": {"Status": health}}}
        return "new"

    def start_container(self, name):
        self.calls.append(("start", name))
        self.containers[name]["State"]["Running"] = True

    def remove_container(self, name, force=False):
        self.calls.append(("remove", name))
        if name not in self.containers:
            raise DockerError(404, "no such container")
        self.containers.pop(name)

    def tag_image(self, ref, repository, tag):
        self.calls.append(("tag", ref, repository, tag))
        image_id = self.tags.get(ref, ref)
        if image_id not in self.images:
            raise DockerError(404, f"No such image: {ref}")
        self._set_tag(f"{repository}:{tag}", image_id)

    def remove_image(self, ref):
        self.calls.append(("rmi", ref))
        if ref in self.tags:
            self._forget_unnamed(self.tags.pop(ref))
        else:
            self.images.pop(ref, None)

    def container_logs(self, name, tail=80):
        return "boom"


def make_updater(tmp_path, docker, opener=None):
    return Updater(str(tmp_path), "arpvpn", docker, buildargs={"ARPVPN_UID": "1000"},
                   opener=opener or FakeOpener(release_tarball()), sleep=lambda s: None)


def queue(tmp_path, tag="v3.1.0"):
    (tmp_path / ".update-request.json").write_text(json.dumps({"id": "abc", "tag": tag, "requested_by": "admin"}))


def test_successful_update_keeps_the_new_image_and_drops_the_backup_name(tmp_path):
    docker = FakeDocker()
    updater = make_updater(tmp_path, docker)
    queue(tmp_path)
    assert updater.run_request(updater.take_request()) is True
    backup = ("tag", "sha256:old", "arpvpn", "local-pre-update")
    assert docker.calls.index(backup) < docker.calls.index(("build", "arpvpn:local", "docker/Dockerfile", {"ARPVPN_UID": "1000"}))
    assert not any(call[0] == "tag" and call[2:] == ("arpvpn", "local") for call in docker.calls)
    assert ("rmi", "arpvpn:local-pre-update") in docker.calls
    assert docker.tags == {"arpvpn:local": "sha256:new"}
    assert "sha256:old" not in docker.images


def test_successful_update_rebuilds_and_swaps_container(tmp_path):
    docker = FakeDocker()
    updater = make_updater(tmp_path, docker)
    queue(tmp_path)
    assert updater.run_request(updater.take_request()) is True
    assert not (tmp_path / ".update-request.json").exists()
    assert ("build", "arpvpn:local", "docker/Dockerfile", {"ARPVPN_UID": "1000"}) in docker.calls
    assert "docker/Dockerfile" in docker.context_names
    assert not any(name.startswith("ARPVPN-3.1.0") for name in docker.context_names)
    assert docker.created_spec["Image"] == "arpvpn:local"
    assert docker.created_spec["Cmd"] == ["/bin/bash", "-lc", "x"]  # compose override kept
    assert "User" not in docker.created_spec  # equal to old image default, so inherited
    assert docker.created_spec["Env"] == ["ARPVPN_HTTP_PORT=8085"]
    assert docker.created_spec["HostConfig"]["Binds"] == ["/srv/data:/data"]
    assert docker.created_spec["Labels"]["com.docker.compose.image"] == "sha256:new"
    assert docker.created_spec["Labels"]["com.docker.compose.service"] == "arpvpn"
    assert ("remove", "arpvpn-pre-update") in docker.calls
    assert "arpvpn-pre-update" not in docker.containers
    status = json.loads((tmp_path / ".updater" / "status.json").read_text())
    assert status["state"] == "success"


def test_unhealthy_update_restores_previous_container(tmp_path):
    docker = FakeDocker(healthy=False)
    updater = make_updater(tmp_path, docker)
    queue(tmp_path)
    assert updater.run_request(updater.take_request()) is False
    assert docker.containers["arpvpn"]["Image"] == "sha256:old"
    assert ("rename", "arpvpn-pre-update", "arpvpn") in docker.calls
    # The build moved the name, so the store only still knows the old image
    # through its backup name; the rollback restores the name from there.
    restore = ("tag", "arpvpn:local-pre-update", "arpvpn", "local")
    assert restore in docker.calls
    assert docker.calls.index(("start", "arpvpn")) < docker.calls.index(restore)
    assert ("rmi", "sha256:new") in docker.calls
    assert docker.tags == {"arpvpn:local": "sha256:old"}
    assert "sha256:old" in docker.images and "sha256:new" not in docker.images
    status = json.loads((tmp_path / ".updater" / "status.json").read_text())
    assert status["state"] == "failed" and "restored" in status["message"]


def test_registry_image_installs_are_left_to_the_pipeline(tmp_path):
    docker = FakeDocker(image="registry.example/arphost/arpvpn:3.0.8")
    updater = make_updater(tmp_path, docker)
    assert updater.heartbeat()["mode"] == "managed"
    queue(tmp_path)
    assert updater.run_request(updater.take_request()) is False
    assert not any(call[0] == "build" for call in docker.calls)


@pytest.mark.parametrize("tag", ["main", "v3.1.0/../../x", "v3.1.0 --evil"])
def test_updater_rejects_non_release_tags(tmp_path, tag):
    docker = FakeDocker()
    opener = FakeOpener(release_tarball())
    updater = make_updater(tmp_path, docker, opener)
    queue(tmp_path, tag)
    assert updater.run_request(updater.take_request()) is False
    assert opener.urls == []


def test_updater_rejects_archives_with_path_traversal(tmp_path):
    docker = FakeDocker()
    opener = FakeOpener(release_tarball([("ARPVPN-3.1.0/../../etc/passwd", b"x")]))
    updater = make_updater(tmp_path, docker, opener)
    queue(tmp_path)
    assert updater.run_request(updater.take_request()) is False
    assert not any(call[0] == "build" for call in docker.calls)
    assert opener.urls == ["https://codeload.github.com/arphost-com/ARPVPN/tar.gz/refs/tags/v3.1.0"]


def test_state_files_are_world_readable_for_the_web_app(tmp_path):
    updater = make_updater(tmp_path, FakeDocker())
    updater.heartbeat()
    mode = os.stat(tmp_path / ".updater" / "heartbeat.json").st_mode & 0o777
    assert mode == 0o644


def test_state_file_writes_refuse_a_planted_symlink(tmp_path, monkeypatch):
    # The web application's user owns the state folder, so it can put a symlink
    # where the updater (root, with the Docker socket) is about to write.
    updater = make_updater(tmp_path, FakeDocker())
    victim = tmp_path / "victim"
    victim.write_text("keep")
    os.chmod(victim, 0o600)
    real_remove = os.remove

    def remove_then_plant(path, *args, **kwargs):
        try:
            real_remove(path, *args, **kwargs)
        except OSError:
            pass
        if str(path).endswith("heartbeat.json.tmp"):
            os.symlink(victim, path)

    monkeypatch.setattr(os, "remove", remove_then_plant)
    with pytest.raises(OSError):
        updater.heartbeat()
    monkeypatch.undo()

    assert victim.read_text() == "keep"
    assert os.stat(victim).st_mode & 0o777 == 0o600
    assert not (tmp_path / ".updater" / "heartbeat.json").exists()


def test_update_log_does_not_follow_a_planted_symlink(tmp_path):
    updater = make_updater(tmp_path, FakeDocker())
    victim = tmp_path / "victim"
    victim.write_text("keep")
    os.chmod(victim, 0o600)
    log_path = tmp_path / ".updater" / "update.log"
    os.symlink(victim, log_path)

    updater.log("hello")
    queue(tmp_path, "not-a-tag")
    updater.run_request(updater.take_request())

    assert victim.read_text() == "keep"
    assert os.stat(victim).st_mode & 0o777 == 0o600


def test_update_log_is_created_readable_and_appended(tmp_path):
    updater = make_updater(tmp_path, FakeDocker())
    updater.log("first")
    updater.log("second")
    log_path = tmp_path / ".updater" / "update.log"
    assert os.stat(log_path).st_mode & 0o777 == 0o644
    lines = log_path.read_text().splitlines()
    assert len(lines) == 2 and lines[0].endswith("first") and lines[1].endswith("second")


def test_tarball_url_override_is_limited_to_https_and_file(monkeypatch):
    from arpvpn.updater.__main__ import tarball_url_from_env
    from arpvpn.updater.core import TARBALL_URL

    monkeypatch.setenv("ARPVPN_UPDATER_TARBALL_URL", "file:///releases/{tag}.tar.gz")
    assert tarball_url_from_env() == "file:///releases/{tag}.tar.gz"
    monkeypatch.setenv("ARPVPN_UPDATER_TARBALL_URL", "http://example.test/{tag}.tar.gz")
    assert tarball_url_from_env() == TARBALL_URL
    monkeypatch.setenv("ARPVPN_UPDATER_TARBALL_URL", "https://mirror.example/fixed.tar.gz")
    assert tarball_url_from_env() == TARBALL_URL


def test_docker_client_uses_daemon_api_version():
    import socket
    import tempfile
    import threading
    from arpvpn.updater.docker_api import DockerClient

    # AF_UNIX paths are limited to about 108 bytes, and pytest's tmp_path can
    # be longer than that on CI runners, so the socket lives in a short dir.
    sock_dir = tempfile.mkdtemp(prefix="arpvpn-", dir="/tmp")
    path = os.path.join(sock_dir, "docker.sock")
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(path)
    server.listen(4)
    seen = []

    def serve():
        for _ in range(2):
            conn, _ = server.accept()
            request = conn.recv(65536).decode()
            seen.append(request.split(" ")[1])
            body = b'{"ApiVersion": "1.56"}' if " /version " in request else b'{"Id": "c1"}'
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                         + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
            conn.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    DockerClient(path, timeout=5).inspect_container("arpvpn")
    thread.join(5)
    server.close()
    shutil.rmtree(sock_dir, ignore_errors=True)
    assert seen == ["/version", "/v1.56/containers/arpvpn/json"]


def test_base_images_come_from_the_dockerfile():
    text = (
        "# syntax=docker/dockerfile:1\n"
        "FROM --platform=linux/amd64 python:3.14-slim-trixie AS base\n"
        "FROM base AS build\n"
        "from registry.example.com:5000/tools/builder@sha256:" + "a" * 64 + "\n"
        "FROM scratch\n"
        "ARG BASE=python:3.13\n"
        "FROM ${BASE}\n"
        "FROM python:3.14-slim-trixie\n"
    )
    assert Updater.base_images(text) == [
        "python:3.14-slim-trixie",
        "registry.example.com:5000/tools/builder@sha256:" + "a" * 64,
    ]


def test_update_downloads_base_images_before_building(tmp_path):
    docker = FakeDocker()
    opener = FakeOpener(release_tarball(dockerfile=b"FROM python:3.14-slim-trixie\nRUN true\n"))
    updater = make_updater(tmp_path, docker, opener)
    queue(tmp_path)
    assert updater.run_request(updater.take_request()) is True
    names = [call[0] for call in docker.calls]
    assert names.index("pull") < names.index("build")
    assert ("pull", "python:3.14-slim-trixie") in docker.calls
    log = (tmp_path / ".updater" / "update.log").read_text()
    assert "Downloading base image python:3.14-slim-trixie." in log


def test_base_image_download_failure_stops_before_the_build(tmp_path):
    docker = FakeDocker(pull_error="toomanyrequests: rate limit")
    opener = FakeOpener(release_tarball(dockerfile=b"FROM python:3.14-slim-trixie\n"))
    updater = make_updater(tmp_path, docker, opener)
    queue(tmp_path)
    assert updater.run_request(updater.take_request()) is False
    assert not any(call[0] in ("build", "stop", "rename", "create") for call in docker.calls)
    assert docker.tags == {"arpvpn:local": "sha256:old"}
    status = json.loads((tmp_path / ".updater" / "status.json").read_text())
    assert "rate limit" in status["message"]
    assert docker.containers["arpvpn"]["State"]["Running"] is True


def test_docker_client_builds_without_a_forced_pull_and_pulls_by_reference():
    import socket
    import tempfile
    import threading
    from arpvpn.updater.docker_api import DockerClient

    sock_dir = tempfile.mkdtemp(prefix="arpvpn-", dir="/tmp")
    path = os.path.join(sock_dir, "docker.sock")
    context = os.path.join(sock_dir, "ctx.tar")
    with tarfile.open(context, "w"):
        pass
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(path)
    server.listen(4)
    seen = []

    def serve():
        for _ in range(3):
            conn, _ = server.accept()
            data = b""
            while b"\r\n\r\n" not in data:
                data += conn.recv(65536)
            head, _, body = data.partition(b"\r\n\r\n")
            length = 0
            for line in head.decode().split("\r\n"):
                if line.lower().startswith("content-length:"):
                    length = int(line.split(":", 1)[1])
            while len(body) < length:
                body += conn.recv(65536)
            target = head.decode().split(" ")[1]
            seen.append(target)
            reply = b'{"ApiVersion": "1.56"}' if target == "/version" else b'{"status": "done"}\n'
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                         + str(len(reply)).encode() + b"\r\nConnection: close\r\n\r\n" + reply)
            conn.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    client = DockerClient(path, timeout=5)
    assert list(client.pull_image("python:3.14-slim-trixie")) == [{"status": "done"}]
    assert list(client.build_image(context, "arpvpn:local", "docker/Dockerfile", {})) == [{"status": "done"}]
    thread.join(5)
    server.close()
    shutil.rmtree(sock_dir, ignore_errors=True)
    assert seen[0] == "/version"
    assert seen[1] == "/v1.56/images/create?fromImage=python%3A3.14-slim-trixie"
    assert seen[2].startswith("/v1.56/build?")
    assert "pull=" not in seen[2] and "version=2" in seen[2]


def test_build_failure_leaves_running_container_untouched(tmp_path):
    docker = FakeDocker(build_error=True)
    updater = make_updater(tmp_path, docker)
    queue(tmp_path)
    assert updater.run_request(updater.take_request()) is False
    assert not any(call[0] in ("stop", "rename", "create") for call in docker.calls)
    assert docker.tags == {"arpvpn:local": "sha256:old"}
    log = (tmp_path / ".updater" / "update.log").read_text()
    assert "[1/2] FROM docker.io/library/python:3.14" in log
    assert "[2/2] RUN install.sh" in log
    assert "Image build failed" in log


def test_buildkit_step_names_are_normalised():
    trace = base64.b64encode(b"\x10[2/9] RUN apt-get update\x00\x11[2/9] RUN apt-get update*").decode()
    assert Updater.buildkit_steps({"id": "moby.buildkit.trace", "aux": trace}) == [
        "[2/9] RUN apt-get update", "[2/9] RUN apt-get update"]


def test_updater_survives_files_it_can_no_longer_chmod(tmp_path, monkeypatch):
    """Regression for docker02: chmod on a log already owned by the data folder's owner raised EPERM."""
    updater = make_updater(tmp_path, FakeDocker())
    updater.log("first line")
    real_chmod = os.chmod

    def chmod_denied_on_existing(path, mode):
        if os.path.exists(path) and not str(path).endswith(".tmp"):
            raise PermissionError(1, "Operation not permitted")
        return real_chmod(path, mode)

    monkeypatch.setattr(os, "chmod", chmod_denied_on_existing)
    queue(tmp_path)
    assert updater.run_request(updater.take_request()) is True
    assert "Update finished." in (tmp_path / ".updater" / "update.log").read_text()


def test_build_context_drops_github_pax_headers(tmp_path):
    long_name = "ARPVPN-3.1.0/" + "/".join(["deep"] * 30) + "/file.py"
    contexts = []

    class RecordingDocker(FakeDocker):
        def build_image(self, context, tag, dockerfile, buildargs):
            contexts.append(Path(context).read_bytes())
            yield from super().build_image(context, tag, dockerfile, buildargs)

    docker = RecordingDocker()
    opener = FakeOpener(release_tarball([(long_name, b"print(1)\n")]))
    updater = make_updater(tmp_path, docker, opener)
    queue(tmp_path)
    assert updater.run_request(updater.take_request()) is True

    raw = contexts[0]
    assert b"comment=" not in raw
    with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
        names = archive.getnames()
        assert "docker/Dockerfile" in names
        assert long_name.split("/", 1)[1] in names
        assert archive.extractfile("docker/Dockerfile").read() == b"FROM scratch\n"
        for member in archive.getmembers():
            assert "comment" not in member.pax_headers


def test_update_stops_before_building_when_docker_forgot_the_running_image(tmp_path):
    # docker03 on 2026-12-11: an older updater built the new image, which took
    # the name, and the containerd store forgot the image still running.
    docker = FakeDocker(running_image="sha256:forgotten")
    updater = make_updater(tmp_path, docker)
    queue(tmp_path)
    assert updater.run_request(updater.take_request()) is False
    assert not any(call[0] in ("build", "pull", "stop", "tag") for call in docker.calls)
    status = json.loads((tmp_path / ".updater" / "status.json").read_text())
    assert "docker/up.sh" in status["message"]
    assert docker.containers["arpvpn"]["State"]["Running"] is True


def test_identical_build_keeps_the_running_container(tmp_path):
    docker = FakeDocker()

    def same_image(context, tag, dockerfile, buildargs):
        docker.calls.append(("build", tag, dockerfile, dict(buildargs)))
        yield {"id": "moby.image.id", "aux": {"ID": "sha256:old"}}

    docker.build_image = same_image
    updater = make_updater(tmp_path, docker)
    queue(tmp_path)
    assert updater.run_request(updater.take_request()) is True
    assert not any(call[0] in ("stop", "create") for call in docker.calls)
    assert docker.tags == {"arpvpn:local": "sha256:old"} and "sha256:old" in docker.images

