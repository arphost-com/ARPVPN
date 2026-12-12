from pathlib import Path
import ast
import subprocess
import sys

import yaml


ROOT = Path(__file__).resolve().parents[1]


def load_pipeline():
    return yaml.safe_load((ROOT / ".gitlab-ci.yml").read_text(encoding="utf-8"))


def test_pipeline_has_required_gates_and_manual_final_jobs():
    pipeline = load_pipeline()

    assert pipeline["default"]["tags"] == ["docker02-shell"]
    # Production updates itself from GitHub releases through the Updates tab.
    assert "deploy:production" not in pipeline
    assert pipeline["rollback:production"]["tags"] == ["docker03"]
    assert pipeline["rollback:production"]["extends"] == ".manual_protected_main_job"
    assert pipeline["publish:github"]["extends"] == ".manual_protected_main_job"
    assert pipeline["publish:github"]["needs"] == ["smoke:docker02"]

    security_jobs = {
        "security:semgrep",
        "security:trivy-repository",
        "security:gitleaks",
        "security:trufflehog",
        "security:dependency-check",
        "security:bandit",
        "security:image",
    }
    assert security_jobs.issubset(pipeline)


def test_pipeline_does_not_embed_private_deploy_paths_or_ssh_workflow():
    source = (ROOT / ".gitlab-ci.yml").read_text(encoding="utf-8")

    assert "/home/debian/" not in source
    assert "10.10.10." not in source
    assert "ssh-keyscan" not in source
    assert "STAGING_SSH_PRIVATE_KEY" not in source
    assert "PROD_SSH_PRIVATE_KEY" not in source
    assert "git push --force" not in source


def test_dashboard_contains_only_operational_peer_and_interface_views():
    source = (ROOT / "arpvpn" / "web" / "templates" / "web" / "index.html").read_text(encoding="utf-8")

    assert "Peer health and session traffic" in source
    assert "Interface throughput" in source
    assert 'href="/wireguard/' not in source
    assert "removeIfaceBtn" not in source
    assert "removePeerBtn" not in source


def test_wireguard_collector_propagates_command_failures():
    source = (ROOT / "arpvpn" / "core" / "tools" / "wg-json").read_text(encoding="utf-8")

    assert "sudo -n wg show all dump" in source
    assert "exec < <(" not in source


def test_release_metadata_validator_passes_for_repository_state():
    completed = subprocess.run(
        [sys.executable, str(ROOT / "scripts/ci/validate_release_metadata.py")],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
    )

    assert completed.returncode == 0, completed.stderr
    assert "3.2.10" in completed.stdout


def _config_load_calls(path: Path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    return [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "load"
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == "config_manager"
    ]


def test_startup_loads_configuration_once_before_router_import():
    main_path = ROOT / "arpvpn" / "__main__.py"
    router_path = ROOT / "arpvpn" / "web" / "router.py"

    main_tree = ast.parse(main_path.read_text(encoding="utf-8"))
    startup_loads = _config_load_calls(main_path)
    router_loads = _config_load_calls(router_path)
    router_import = next(
        node
        for node in main_tree.body
        if isinstance(node, ast.ImportFrom)
        and node.module == "arpvpn.web.router"
    )

    assert len(startup_loads) == 1
    assert router_loads == []
    assert startup_loads[0].lineno < router_import.lineno


def test_runtime_image_removes_build_only_pip_tooling():
    dockerfile = (ROOT / "docker" / "Dockerfile").read_text(encoding="utf-8")

    assert "/site-packages/pip-*.dist-info" in dockerfile
    assert "/ensurepip/_bundled/pip-*.whl" in dockerfile


def test_runtime_image_applies_debian_security_updates():
    dockerfile = (ROOT / "docker/Dockerfile").read_text(encoding="utf-8")
    assert "apt-get upgrade -y --no-install-recommends" in dockerfile


def test_update_env_preserves_comments_and_replaces_duplicate_keys(tmp_path):
    env_path = tmp_path / ".env"
    env_path.write_text("# retained\nARPVPN_IMAGE=old\nARPVPN_IMAGE=duplicate\nOTHER=kept\n")

    subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts/ci/update_env.py"),
            str(env_path),
            "ARPVPN_IMAGE=registry/project@sha256:abc",
            "DATA_FOLDER=/srv/arpvpn/data",
        ],
        cwd=ROOT,
        check=True,
    )

    assert env_path.read_text() == (
        "# retained\n"
        "ARPVPN_IMAGE=registry/project@sha256:abc\n"
        "OTHER=kept\n"
        "DATA_FOLDER=/srv/arpvpn/data\n"
    )


def test_deploy_uses_the_image_built_on_the_host_by_id():
    deploy_source = (ROOT / "scripts" / "ci" / "deploy_local.sh").read_text(encoding="utf-8")

    assert 'observed_image_id" != "$ARPVPN_EXPECTED_IMAGE_ID' in deploy_source
    assert "^arpvpn-ci:" in deploy_source
    assert "--no-build --pull never" in deploy_source


def test_no_job_or_script_uses_a_container_registry():
    sources = {".gitlab-ci.yml": (ROOT / ".gitlab-ci.yml").read_text(encoding="utf-8")}
    for path in sorted((ROOT / "scripts" / "ci").iterdir()):
        if not path.is_file() or path.suffix not in (".sh", ".py"):
            continue
        sources[str(path.relative_to(ROOT))] = path.read_text(encoding="utf-8")
    for name, source in sources.items():
        for needle in ("CI_REGISTRY", "docker push", "docker login", "docker pull", "10.10.10.96:5050"):
            assert needle not in source, f"{needle} in {name}"
    pipeline = load_pipeline()
    assert "publish:validated-image" not in pipeline
    assert "promote" not in pipeline["stages"]
    assert not (ROOT / "scripts" / "ci" / "promote_image.sh").exists()
    assert pipeline["variables"]["ARPVPN_COMMIT_IMAGE"] == "arpvpn-ci:p$CI_PIPELINE_ID"


def test_only_the_main_pipeline_keeps_its_image_on_docker02():
    after = "\n".join(load_pipeline()["security:image"]["after_script"])
    assert '"${CI_COMMIT_BRANCH:-}" != "$CI_DEFAULT_BRANCH"' in after
    assert '"$CI_JOB_STATUS" != "success"' in after
    assert 'docker image rm "$ARPVPN_COMMIT_IMAGE"' in after


def test_production_rollback_rebuilds_its_own_commit():
    pipeline = load_pipeline()
    assert pipeline["rollback:production"]["script"] == ["./scripts/ci/rollback_production.sh"]
    source = (ROOT / "scripts" / "ci" / "rollback_production.sh").read_text(encoding="utf-8")
    assert 'git -C "$CI_PROJECT_DIR" archive --format=tar HEAD' in source
    assert "build --pull arpvpn" in source
    assert "up -d --no-build --pull never --force-recreate arpvpn arpvpn-updater" in source
    assert "smoke_local.sh" in source
    # Production's checkout is never written to.
    assert "sudo -n install" not in source and "update_env" not in source


def test_github_publication_uses_forced_askpass_without_embedding_a_secret():
    publish_source = (ROOT / "scripts" / "ci" / "publish_github.sh").read_text(
        encoding="utf-8"
    )
    askpass_source = (ROOT / "scripts" / "ci" / "github_askpass.sh").read_text(
        encoding="utf-8"
    )

    assert "https://x-access-token@github.com/arphost-com/ARPVPN.git" in publish_source
    assert publish_source.count("credential.interactive=always") == 4
    assert 'refs/tags/$release_tag' in publish_source
    assert "refusing to move it" in publish_source
    assert "GITHUB_PAT" not in publish_source.split("github_url=", 1)[1].splitlines()[0]
    assert "${GITHUB_PAT:?}" in askpass_source
    assert "GITHUB_PUSH_TOKEN" not in publish_source + askpass_source
    assert "tr '[:upper:]' '[:lower:]'" in askpass_source


def test_pipeline_lints_python_and_prunes_old_images():
    pipeline = yaml.safe_load((ROOT / ".gitlab-ci.yml").read_text(encoding="utf-8"))
    test_script = "\n".join(pipeline["test:python"]["script"])
    assert "flake8 --select=F arpvpn tests scripts" in test_script
    assert pipeline["smoke:docker02"]["script"][-1] == "./scripts/ci/prune_images.sh"
    assert "prune_images" not in "\n".join(pipeline["rollback:production"]["script"])
    prune_source = (ROOT / "scripts/ci/prune_images.sh").read_text(encoding="utf-8")
    assert 'docker image prune -a -f --filter "until=2h"' in prune_source
    assert "docker builder prune -a -f" in prune_source
    assert "volume" not in prune_source.replace("Volumes and stopped", "")
    assert "docker system prune" not in prune_source
    assert prune_source.rstrip().splitlines()[-1] == "exit 0"


def test_production_job_starts_the_updater_and_smoke_prints_logs():
    pipeline = yaml.safe_load((ROOT / ".gitlab-ci.yml").read_text(encoding="utf-8"))
    assert "ARPVPN_START_UPDATER" not in pipeline["deploy:docker02"]["variables"]
    deploy_source = (ROOT / "scripts/ci/deploy_local.sh").read_text(encoding="utf-8")
    assert '"${services[@]}"' in deploy_source
    smoke_source = (ROOT / "scripts/ci/smoke_local.sh").read_text(encoding="utf-8")
    assert smoke_source.count("show_failure\n      exit 1") == 1
    assert smoke_source.count("show_failure\n    exit 1") == 1


def test_trivy_jobs_share_a_resource_group():
    pipeline = yaml.safe_load((ROOT / ".gitlab-ci.yml").read_text(encoding="utf-8"))
    assert pipeline["security:trivy-repository"]["resource_group"] == "trivy-docker02"
    assert pipeline["security:image"]["resource_group"] == "trivy-docker02"


def test_compose_never_pulls_the_updater_image():
    # The updater shares the image the arpvpn service builds. Without this a
    # first install prints a registry pull error before the build starts.
    compose = yaml.safe_load((ROOT / "docker/docker-compose.yaml").read_text(encoding="utf-8"))
    services = compose["services"]
    assert "build" in services["arpvpn"]
    assert "build" not in services["arpvpn-updater"]
    assert services["arpvpn-updater"]["image"] == services["arpvpn"]["image"]
    assert services["arpvpn-updater"]["pull_policy"] == "never"


def test_up_script_passes_the_checked_data_folder_to_compose():
    source = (ROOT / "docker/up.sh").read_text(encoding="utf-8")
    assert source.index('export DATA_FOLDER="$data_folder"') < source.index("exec docker compose")


def test_docker02_smoke_checks_a_fresh_install_before_pruning():
    pipeline = load_pipeline()
    script = pipeline["smoke:docker02"]["script"]
    assert script.index("./scripts/ci/smoke_fresh_install.sh") < script.index("./scripts/ci/prune_images.sh")
    source = (ROOT / "scripts/ci/smoke_fresh_install.sh").read_text(encoding="utf-8")
    assert "trap cleanup EXIT" in source
    assert '-p "127.0.0.1:${http_port}:8085"' in source
    assert "--network host" not in source


def test_every_pipeline_runs_the_two_nic_routing_check_on_the_built_image():
    script = "\n".join(load_pipeline()["security:image"]["script"])
    assert script.index("./scripts/ci/smoke_two_nic.sh") < script.index("trivy image")
    source = (ROOT / "scripts/ci/smoke_two_nic.sh").read_text(encoding="utf-8")
    # Its own network namespace: never the host's routes or firewall.
    assert "--network host" not in source and "--privileged" not in source
    assert "docker run --rm -i --cap-add NET_ADMIN" in source


def test_page_scripts_are_tested_in_a_throwaway_node_image():
    pipeline = load_pipeline()
    assert "test:js" in pipeline["build:image"]["needs"]
    script = "\n".join(pipeline["test:js"]["script"])
    assert 'docker image rm "$NODE_TEST_IMAGE"' in script
    assert '"$CI_PROJECT_DIR:/src:ro"' in script
    assert (ROOT / "tests/js/route_rows.test.mjs").exists()


def test_every_pipeline_runs_the_updater_against_a_containerd_store_engine():
    script = "\n".join(load_pipeline()["security:image"]["script"])
    assert script.index("./scripts/ci/smoke_updater_engine.sh") < script.index("trivy image")
    source = (ROOT / "scripts/ci/smoke_updater_engine.sh").read_text(encoding="utf-8")
    assert "containerd-snapshotter" in source and "trap cleanup EXIT" in source
    assert 'docker image rm "$engine_image"' in source
    check = (ROOT / "scripts/ci/updater_engine_check.py").read_text(encoding="utf-8")
    assert "io.containerd.snapshotter.v1" in check


def test_wireguard_tools_download_has_a_checked_fallback():
    source = (ROOT / "scripts/install.sh").read_text(encoding="utf-8")
    assert "https://git.zx2c4.com/wireguard-tools/snapshot/" in source
    assert "https://github.com/WireGuard/wireguard-tools/archive/refs/tags/" in source
    assert "af459827b80bfd31b83b08077f4b5843acb7d18ad9a33a2ef532d3090f291fbf" in source
    assert "859f8af03702db5e5c43f8ece77f5ebef40a2f4627c3e03997a031d4940ea9bc" in source
    assert "checksum mismatch" in source


def test_scripts_the_build_and_pipeline_run_are_executable():
    import os
    for path in ["scripts/install.sh", "build.sh", "docker/up.sh", *sorted(
            str(p.relative_to(ROOT)) for p in (ROOT / "scripts/ci").glob("*.sh"))]:
        assert os.access(ROOT / path, os.X_OK), f"{path} lost its executable bit"


def _run_wireguard_download(tmp_path, primary_body, mirror_body):
    import hashlib
    import os
    import stat
    source = (ROOT / "scripts/install.sh").read_text(encoding="utf-8")
    start = source.index("install_wireguard_tools_from_source() {")
    function = source[start:source.index("\n}\n", start) + 3]
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (tmp_path / "primary").write_bytes(primary_body)
    (tmp_path / "mirror").write_bytes(mirror_body)
    stubs = {
        # curl: write the file that stands in for the URL, like an HTTP 200.
        "curl": '#!/bin/bash\nout=""; url=""\nwhile [ $# -gt 0 ]; do case "$1" in -o) out="$2"; shift 2;; '
                'http*) url="$1"; shift;; *) shift;; esac; done\n'
                'case "$url" in *zx2c4*) cp "$STUB/primary" "$out";; *github*) cp "$STUB/mirror" "$out";; esac\n',
        "tar": '#!/bin/bash\ncat "$2" > "$STUB/used"\n',
        "make": "#!/bin/bash\nexit 0\n",
        "wg": "#!/bin/bash\necho wireguard-tools\n",
    }
    for name, body in stubs.items():
        path = bin_dir / name
        path.write_text(body)
        path.chmod(path.stat().st_mode | stat.S_IXUSR)
    script = (
        "set -euo pipefail\n"
        'debug() { :; }; info() { :; }; warn() { echo "WARN $*" >&2; }; fatal() { echo "FATAL $*" >&2; }\n'
        'WIREGUARD_TOOLS_VERSION=1.0.20260223\n'
        f'WIREGUARD_TOOLS_SHA256={hashlib.sha256(b"primary-good").hexdigest()}\n'
        f'WIREGUARD_TOOLS_MIRROR_SHA256={hashlib.sha256(b"mirror-good").hexdigest()}\n'
        + function + "install_wireguard_tools_from_source\n"
    )
    env = dict(os.environ, PATH=f"{bin_dir}:{os.environ['PATH']}", STUB=str(tmp_path))
    result = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True)
    used = (tmp_path / "used").read_bytes() if (tmp_path / "used").exists() else None
    return result, used


def test_wireguard_tools_empty_reply_falls_back_to_the_verified_mirror(tmp_path):
    result, used = _run_wireguard_download(tmp_path, b"", b"mirror-good")
    assert result.returncode == 0, result.stderr
    assert used == b"mirror-good"
    assert "checksum mismatch" in result.stderr


def test_wireguard_tools_uses_the_primary_source_when_it_verifies(tmp_path):
    result, used = _run_wireguard_download(tmp_path, b"primary-good", b"mirror-good")
    assert result.returncode == 0, result.stderr
    assert used == b"primary-good"


def test_wireguard_tools_never_uses_an_unverified_archive(tmp_path):
    result, used = _run_wireguard_download(tmp_path, b"tampered", b"also tampered")
    assert result.returncode != 0
    assert used is None
    assert "Unable to get a verified copy" in result.stderr

