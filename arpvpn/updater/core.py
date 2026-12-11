"""ARPVPN updater: rebuild the ARPVPN container from a GitHub release tag.

Runs in its own container with the Docker socket and the ARPVPN data folder
mounted and no published ports. The web application can only drop a request
file naming a release tag; everything else (repository, image name, container
to replace) comes from this container's own environment.
"""

import base64
import io
import json
import os
import re
import tarfile
import tempfile
import time
import urllib.request
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

from arpvpn.updater.docker_api import DockerClient, DockerError

RELEASE_TAG_PATTERN = re.compile(r"^v\d+\.\d+\.\d+$")
BUILDKIT_STEP_PATTERN = re.compile(rb"\[\s*\d+/\d+\][ -~]{3,200}")
DEFAULT_REPOSITORY = "arphost-com/ARPVPN"
TARBALL_URL = "https://codeload.github.com/{repo}/tar.gz/refs/tags/{tag}"
DOCKERFILE = "docker/Dockerfile"
MAX_TARBALL_BYTES = 50 * 1024 * 1024
HEALTH_TIMEOUT_SECONDS = 240
NO_HEALTHCHECK_SETTLE_SECONDS = 20
OLD_SUFFIX = "-pre-update"
# Tag suffix that keeps the running image known to Docker during an update.
BACKUP_TAG_SUFFIX = "-pre-update"
COMPOSE_IMAGE_LABEL = "com.docker.compose.image"

# Container settings that compose copies from the image unless the compose file
# overrides them. When they still equal the old image's values we drop them so
# the new image's defaults apply.
INHERITABLE_CONFIG_KEYS = ("Cmd", "Entrypoint", "WorkingDir", "User", "Healthcheck",
                           "ExposedPorts", "StopSignal", "Shell", "OnBuild", "ArgsEscaped")
DROP_CONFIG_KEYS = ("Image", "Hostname", "Domainname")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class UpdateFailed(Exception):
    pass


class Updater:

    def __init__(self, data_dir: str, target: str, docker: DockerClient,
                 repository: str = DEFAULT_REPOSITORY, buildargs: Optional[Dict[str, str]] = None,
                 tarball_url: str = TARBALL_URL,
                 opener: Callable[..., Any] = urllib.request.urlopen, sleep: Callable[[float], None] = time.sleep):
        self.data_dir = data_dir
        self.state_dir = os.path.join(data_dir, ".updater")
        self.request_path = os.path.join(data_dir, ".update-request.json")
        self.target = target
        self.docker = docker
        self.repository = repository
        self.buildargs = dict(buildargs or {})
        self.tarball_url = tarball_url or TARBALL_URL
        self.opener = opener
        self.sleep = sleep
        try:
            stat = os.stat(data_dir)
            self.owner = (stat.st_uid, stat.st_gid)
        except OSError:
            self.owner = None
        os.makedirs(self.state_dir, mode=0o755, exist_ok=True)
        self._own(self.state_dir)

    def _own(self, path: str):
        """Give updater files to the data folder's owner so the host user can manage them."""
        if self.owner is None:
            return
        try:
            os.chown(path, *self.owner, follow_symlinks=False)
        except OSError:
            pass

    # State files -------------------------------------------------------------
    def _create_state_file(self, path: str) -> int:
        """Create a state file readable by the web app and owned by the data folder's owner.

        The state folder belongs to the web application's user while this
        process is root with the Docker socket mounted. Mode and owner are
        therefore set on the open descriptor of a file this process created,
        never by path, so a symlink swapped in by a compromised web application
        cannot redirect them to another file. Creation fails if anything,
        including a symlink, already sits at the path.
        """
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags, 0o644)
        try:
            os.fchmod(fd, 0o644)
        except OSError:
            pass
        if self.owner is not None:
            try:
                os.fchown(fd, *self.owner)
            except OSError:
                pass
        return fd

    def _write_json(self, filename: str, data: Dict[str, Any]):
        path = os.path.join(self.state_dir, filename)
        temp_path = f"{path}.tmp"
        try:
            os.remove(temp_path)
        except OSError:
            pass
        with os.fdopen(self._create_state_file(temp_path), "w", encoding="utf-8") as handle:
            json.dump(data, handle)
        os.replace(temp_path, path)

    def log(self, message: str):
        line = f"[{utc_now()}] {message}\n"
        path = os.path.join(self.state_dir, "update.log")
        try:
            try:
                fd = self._create_state_file(path)
            except FileExistsError:
                fd = os.open(path, os.O_WRONLY | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0))
            with os.fdopen(fd, "a", encoding="utf-8") as handle:
                handle.write(line)
        except OSError as exc:
            print(f"unable to write update log: {exc}", flush=True)
        print(line, end="", flush=True)

    def set_status(self, **fields):
        self.status.update(fields)
        self._write_json("status.json", self.status)

    # Target inspection ---------------------------------------------------------
    def describe_target(self) -> Dict[str, str]:
        try:
            container = self.docker.inspect_container(self.target)
        except DockerError as exc:
            if exc.status == 404:
                return {"mode": "error", "detail": f"Container '{self.target}' was not found."}
            return {"mode": "error", "detail": str(exc)}
        image = str(container.get("Config", {}).get("Image", ""))
        if "/" in image or "@" in image:
            return {"mode": "managed",
                    "detail": "This install runs a registry image and is updated by its deployment pipeline, not from here."}
        if not image:
            return {"mode": "error", "detail": "Unable to determine the ARPVPN image name."}
        return {"mode": "ready", "detail": "", "image": image}

    def heartbeat(self):
        state = self.describe_target()
        state["ts"] = time.time()
        state["target"] = self.target
        self._write_json("heartbeat.json", state)
        return state

    # Request handling -----------------------------------------------------------
    def take_request(self) -> Optional[Dict[str, Any]]:
        if not os.path.exists(self.request_path):
            return None
        try:
            with open(self.request_path, "r", encoding="utf-8") as handle:
                request = json.load(handle)
        except (OSError, ValueError):
            request = None
        try:
            os.remove(self.request_path)
        except OSError:
            pass
        if not isinstance(request, dict):
            self.log("Ignored an unreadable update request.")
            return None
        return request

    def run_request(self, request: Dict[str, Any]) -> bool:
        tag = str(request.get("tag", ""))
        self.status = {
            "state": "running",
            "step": "validating",
            "request_id": str(request.get("id", ""))[:32],
            "target_tag": tag[:32],
            "from_version": str(request.get("from_version", ""))[:32],
            "requested_by": str(request.get("requested_by", ""))[:64],
            "started_at": utc_now(),
            "finished_at": None,
            "message": "",
        }
        self._write_json("status.json", self.status)
        log_path = os.path.join(self.state_dir, "update.log")
        try:
            # Empty the previous run's log without following a symlink.
            os.close(os.open(log_path, os.O_WRONLY | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)))
        except OSError:
            pass
        try:
            if not RELEASE_TAG_PATTERN.match(tag):
                raise UpdateFailed(f"Refusing update: '{tag}' is not a release tag.")
            target = self.describe_target()
            if target["mode"] != "ready":
                raise UpdateFailed(target["detail"])
            self.log(f"Updating {self.target} to {tag} (requested by {self.status['requested_by'] or 'unknown'}).")
            self.perform_update(tag, target["image"])
        except UpdateFailed as exc:
            self.log(f"ERROR: {exc}")
            self.set_status(state="failed", step="done", finished_at=utc_now(), message=str(exc))
            return False
        except Exception as exc:  # pragma: no cover - unexpected failure path
            self.log(f"ERROR: unexpected failure: {exc}")
            self.set_status(state="failed", step="done", finished_at=utc_now(), message=f"Unexpected failure: {exc}")
            return False
        self.log("Update finished.")
        self.set_status(state="success", step="done", finished_at=utc_now(),
                        message=f"ARPVPN is now running {tag}.")
        return True

    # Update steps -----------------------------------------------------------------
    @staticmethod
    def split_image(image: str):
        repository, _, tag = image.rpartition(":")
        if not repository or "/" in tag:
            repository, tag = image, "latest"
        return repository, tag

    def backup_ref(self, image: str) -> str:
        repository, tag = self.split_image(image)
        return f"{repository}:{tag}{BACKUP_TAG_SUFFIX}"

    def perform_update(self, tag: str, image: str):
        # Look at the running image and give it a second name before building.
        # With Docker's containerd image store, the build moving the image name
        # makes Docker forget the previous image, even while a container still
        # runs it, so it could neither be inspected nor brought back afterwards.
        container = self.docker.inspect_container(self.target)
        old_image_id = str(container.get("Image", ""))
        try:
            if not old_image_id:
                raise DockerError(404, "the running container reports no image")
            old_image = self.docker.inspect_image(old_image_id)
        except DockerError as exc:
            raise UpdateFailed(
                "Docker no longer knows the image the running ARPVPN container was started from, so an update "
                "could not be rolled back. Run docker/up.sh in the ARPVPN folder once, then update from here."
            ) from exc
        backup = self.backup_ref(image)
        backup_repository, backup_tag = self.split_image(backup)
        self.docker.tag_image(old_image_id, backup_repository, backup_tag)
        replaced = False
        try:
            self.set_status(step="downloading")
            with tempfile.TemporaryDirectory(prefix="arpvpn-update-") as workdir:
                context_path = os.path.join(workdir, "context.tar")
                self.download_context(tag, context_path)
                self.set_status(step="building")
                self.pull_base_images(context_path)
                self.build(context_path, image)
            self.set_status(step="replacing")
            replaced = self.replace_container(image, container, old_image_id, old_image, backup)
        except Exception:
            if not replaced:
                # The build may already have moved the image name; point it
                # back at the running image before the backup name goes.
                self.restore_image_tag(image, backup, failed_image_id="", quiet=True)
            raise
        finally:
            try:
                self.docker.remove_image(backup)
            except DockerError:
                pass

    def download_context(self, tag: str, context_path: str):
        url = self.tarball_url.format(repo=self.repository, tag=tag)
        source = "GitHub" if self.tarball_url == TARBALL_URL else url
        self.log(f"Downloading {self.repository} {tag} from {source}.")
        try:
            with self.opener(url, timeout=120) as response:
                data = response.read(MAX_TARBALL_BYTES + 1)
        except Exception as exc:
            raise UpdateFailed(f"Download failed: {exc}") from exc
        if len(data) > MAX_TARBALL_BYTES:
            raise UpdateFailed("Download is larger than expected; refusing to build it.")
        # GitHub tarballs wrap everything in "<repo>-<tag>/"; strip it so the
        # repository root becomes the build context root.
        try:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as source, \
                    tarfile.open(context_path, mode="w") as context:
                for member in source.getmembers():
                    parts = member.name.split("/", 1)
                    if len(parts) < 2 or not parts[1]:
                        continue
                    name = parts[1]
                    if name.startswith("/") or ".." in name.split("/"):
                        raise UpdateFailed(f"Unsafe path in release archive: {member.name}")
                    if member.issym() or member.islnk():
                        link = member.linkname
                        if link.startswith("/") or ".." in link.split("/"):
                            raise UpdateFailed(f"Unsafe link in release archive: {member.name}")
                    member.name = name
                    # GitHub archives carry a global pax header with the commit
                    # id, and tarfile copies it onto every member. Docker 29's
                    # BuildKit misreads a context with those per-file headers and
                    # parses the wrong file as the Dockerfile. Drop them, and any
                    # stale "path" record from the old prefixed name; tarfile
                    # writes the headers a member really needs by itself.
                    member.pax_headers = {}
                    fileobj = source.extractfile(member) if member.isfile() else None
                    context.addfile(member, fileobj)
        except tarfile.TarError as exc:
            raise UpdateFailed(f"Release archive is not a valid tarball: {exc}") from exc
        with tarfile.open(context_path, mode="r") as check:
            if DOCKERFILE not in check.getnames():
                raise UpdateFailed(f"Release archive does not contain {DOCKERFILE}.")

    @staticmethod
    def buildkit_steps(message: Dict[str, Any]) -> List[str]:
        """Pull human-readable step names ("[3/21] RUN ...") out of a BuildKit trace message."""
        if message.get("id") != "moby.buildkit.trace" or not isinstance(message.get("aux"), str):
            return []
        try:
            raw = base64.b64decode(message["aux"])
        except (ValueError, TypeError):
            return []
        steps = []
        for match in BUILDKIT_STEP_PATTERN.findall(raw):
            # BuildKit repeats a vertex when it completes, sometimes with a
            # trailing marker byte; normalise so each step is logged once.
            step = match.decode("ascii", errors="replace").strip().rstrip("*").strip()
            if step:
                steps.append(step)
        return steps

    @staticmethod
    def base_images(dockerfile_text: str) -> List[str]:
        """Image references the Dockerfile builds FROM, leaving out its own stages and scratch."""
        images: List[str] = []
        stages = set()
        for raw_line in dockerfile_text.splitlines():
            parts = raw_line.strip().split()
            if len(parts) < 2 or parts[0].upper() != "FROM":
                continue
            args = [part for part in parts[1:] if not part.startswith("--")]
            if not args:
                continue
            reference = args[0]
            if len(args) >= 3 and args[1].upper() == "AS":
                stages.add(args[2].lower())
            # A reference built from an ARG is resolved by the build itself.
            if reference.lower() in stages or reference.lower() == "scratch" or "$" in reference:
                continue
            if reference not in images:
                images.append(reference)
        return images

    def pull_base_images(self, context_path: str):
        """Download the base images before the build so BuildKit never has to look them up itself."""
        try:
            with tarfile.open(context_path, mode="r") as context:
                member = context.extractfile(DOCKERFILE)
                dockerfile_text = member.read().decode("utf-8", errors="replace") if member else ""
        except (tarfile.TarError, KeyError, OSError) as exc:
            raise UpdateFailed(f"Unable to read {DOCKERFILE} from the release: {exc}") from exc
        for reference in self.base_images(dockerfile_text):
            self.log(f"Downloading base image {reference}.")
            try:
                for message in self.docker.pull_image(reference):
                    if message.get("error"):
                        detail = (message.get("errorDetail") or {}).get("message") or message["error"]
                        raise UpdateFailed(f"Downloading base image {reference} failed: {str(detail).strip()}")
            except DockerError as exc:
                raise UpdateFailed(f"Downloading base image {reference} failed: {exc}") from exc

    def build(self, context_path: str, image: str):
        self.log(f"Building image {image}. This takes several minutes.")
        seen_steps: List[str] = []
        built = False
        for message in self.docker.build_image(context_path, image, DOCKERFILE, self.buildargs):
            if message.get("error"):
                detail = (message.get("errorDetail") or {}).get("message") or message["error"]
                raise UpdateFailed(f"Image build failed: {str(detail).strip()}")
            for step in self.buildkit_steps(message):
                if step not in seen_steps:
                    seen_steps.append(step)
                    self.log(f"  {step[:160]}")
            if message.get("id") == "moby.image.id":
                built = True
            text = str(message.get("stream", "")).strip()
            if text.startswith("Step ") or text.startswith("Successfully"):
                self.log(f"  {text}")
                built = built or text.startswith("Successfully")
        if not built:
            raise UpdateFailed("Image build ended without producing an image.")
        self.log("Image build finished.")

    @staticmethod
    def _creation_spec(container: Dict[str, Any], old_image: Dict[str, Any], image: str,
                       new_image_id: str = "") -> Dict[str, Any]:
        config = dict(container.get("Config", {}))
        image_config = old_image.get("Config", {}) or {}
        for key in DROP_CONFIG_KEYS:
            config.pop(key, None)
        for key in INHERITABLE_CONFIG_KEYS:
            if key in config and config.get(key) == image_config.get(key):
                config.pop(key)
        image_env = set(image_config.get("Env") or [])
        config["Env"] = [item for item in (config.get("Env") or []) if item not in image_env]
        # Keep every container label. Compose stamps its project/service labels
        # onto images it builds too, so dropping labels that match the old image
        # would strip them from the new container and Compose would no longer
        # recognise it (seen on docker02: "container name already in use").
        config["Labels"] = dict(config.get("Labels") or {})
        # Compose records the image ID it created the container from; keep it
        # truthful so a later "compose up" compares against the real image.
        if new_image_id and COMPOSE_IMAGE_LABEL in config["Labels"]:
            config["Labels"][COMPOSE_IMAGE_LABEL] = new_image_id
        config["Image"] = image
        host_config = dict(container.get("HostConfig", {}))
        spec = dict(config)
        spec["HostConfig"] = host_config
        network_mode = host_config.get("NetworkMode", "")
        networks = (container.get("NetworkSettings", {}) or {}).get("Networks", {}) or {}
        if networks and network_mode not in ("host", "none") and not network_mode.startswith("container:"):
            spec["NetworkingConfig"] = {"EndpointsConfig": {
                name: {key: value for key, value in (settings or {}).items()
                       if key in ("Aliases", "IPAMConfig", "Links", "DriverOpts") and value}
                for name, settings in networks.items()
            }}
        return spec

    def wait_healthy(self, name: str) -> bool:
        deadline = time.time() + HEALTH_TIMEOUT_SECONDS
        settle_until = time.time() + NO_HEALTHCHECK_SETTLE_SECONDS
        while time.time() < deadline:
            state = self.docker.inspect_container(name).get("State", {})
            if not state.get("Running") and state.get("Status") in ("exited", "dead"):
                return False
            health = (state.get("Health") or {}).get("Status")
            if health == "healthy":
                return True
            if health == "unhealthy":
                return False
            if health is None and state.get("Running") and time.time() >= settle_until:
                return True
            self.sleep(3)
        return False

    def replace_container(self, image: str, container: Dict[str, Any], old_image_id: str,
                          old_image: Dict[str, Any], backup: str) -> bool:
        """Swap the running container for one from the new image. Returns True once it is replaced."""
        name = self.target
        old_name = f"{name}{OLD_SUFFIX}"
        new_image = self.docker.inspect_image(image)
        if new_image.get("Id") == old_image_id:
            self.log("The built image is identical to the running one; nothing to replace.")
            return True
        spec = self._creation_spec(container, old_image, image, new_image.get("Id", ""))
        try:
            self.docker.remove_container(old_name, force=True)
        except DockerError:
            pass

        self.log("Stopping the current ARPVPN container.")
        self.docker.stop_container(name)
        self.docker.rename_container(name, old_name)
        try:
            self.docker.create_container(name, spec)
            self.docker.start_container(name)
            self.log("Waiting for the new container to report healthy.")
            healthy = self.wait_healthy(name)
        except DockerError as exc:
            self.log(f"Starting the new container failed: {exc}")
            healthy = False
        if healthy:
            # The previous image goes when its backup name is removed.
            self.log("New container is healthy; removing the previous one.")
            self.docker.remove_container(old_name, force=True)
            return True
        self.set_status(step="rolling back")
        try:
            for line in self.docker.container_logs(name, tail=40).splitlines():
                self.log(f"  new container: {line}")
        except DockerError:
            pass
        self.log("New container did not become healthy. Restoring the previous version.")
        try:
            self.docker.remove_container(name, force=True)
        except DockerError:
            pass
        self.docker.rename_container(old_name, name)
        self.docker.start_container(name)
        self.restore_image_tag(image, backup, new_image.get("Id", ""))
        raise UpdateFailed("The new version did not start correctly, so the previous version was restored.")

    def restore_image_tag(self, image: str, backup: str, failed_image_id: str, quiet: bool = False):
        """Point the image name back at the previous build so a later compose up cannot start the failed one."""
        repository, tag = self.split_image(image)
        try:
            old_image_id = self.docker.inspect_image(backup).get("Id", "")
            self.docker.tag_image(backup, repository, tag)
            if not quiet:
                self.log(f"Image {image} points at the previous build again.")
        except DockerError as exc:
            self.log(f"WARNING: could not re-tag {image} to the previous build: {exc}")
            return
        if failed_image_id and failed_image_id != old_image_id:
            try:
                self.docker.remove_image(failed_image_id)
            except DockerError:
                pass

    # Main loop --------------------------------------------------------------------
    def run_forever(self, poll_seconds: float = 5.0, heartbeat_seconds: float = 15.0):
        self.status = {"state": "idle"}
        existing = os.path.join(self.state_dir, "status.json")
        if os.path.exists(existing):
            try:
                with open(existing, "r", encoding="utf-8") as handle:
                    previous = json.load(handle)
                if previous.get("state") == "running":
                    previous.update(state="failed", step="done", finished_at=utc_now(),
                                    message="The updater restarted while an update was running.")
                    self._write_json("status.json", previous)
            except (OSError, ValueError):
                pass
        last_heartbeat = 0.0
        while True:
            if time.time() - last_heartbeat >= heartbeat_seconds:
                try:
                    self.heartbeat()
                except Exception as exc:  # pragma: no cover - keep the loop alive
                    print(f"heartbeat failed: {exc}", flush=True)
                last_heartbeat = time.time()
            request = self.take_request()
            if request:
                self.run_request(request)
                last_heartbeat = 0.0
            self.sleep(poll_seconds)
