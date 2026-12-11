GitLab Deployment Pipeline
==========================

ARPVPN uses its private GitLab project as the authoritative CI/CD and deployment
source. The public GitHub repository is updated only by the manual
``publish:github`` job after the same GitLab commit has passed the docker02
deployment and smoke test. Production on docker03 is not deployed by the
pipeline. It updates itself from the published GitHub release through
**Settings > Updates**, the same way customer installs do. The pipeline contains
no credentials, private hostnames, or private deployment paths.

The workflow runs only when ``CI_PROJECT_VISIBILITY`` is ``private``. Host
deployment jobs require the protected default branch. The emergency docker03
rollback and GitHub publication remain explicit manual actions.

Runner routing
--------------

* ``docker02-shell`` runs validation, tests, repository security, image build and
  scan, development deployment, smoke validation, and image promotion.
* ``docker03`` runs only the manual emergency rollback job.
* Both are shell runners on their target Docker hosts. Deployment uses the local
  ``debian`` service account through passwordless non-interactive ``sudo``;
  ``gitlab-runner`` remains an orchestration account and must not own deployment
  or runtime data.

Pipeline flow
-------------

1. ``validate:repository`` checks release metadata, pipeline YAML, Compose
   rendering with CI-only values, and Git whitespace.
2. ``test:python`` compiles the source, runs the complete pytest suite, validates
   OpenAPI, and verifies generated API artifacts.
3. Dedicated security jobs run Semgrep, Trivy repository scanning, Gitleaks,
   TruffleHog, Dependency-Check, and Bandit. High-signal findings block the build
   and reports are retained for one week.
4. ``build:image`` builds the versioned release archive and the container image on
   docker02 as ``arpvpn-ci:p<pipeline id>`` and records its image ID in a dotenv
   artifact. No container registry is used. The only images downloaded are the
   public base images named in the Dockerfile.
5. ``security:image`` checks that the tag still has the recorded image ID, then
   blocks root/no-user images, missing health checks, embedded version
   mismatches, and high/critical Trivy image findings. It also runs the start
   and stop commands ARPVPN writes for an interface inside a throwaway container
   with a public and a private network interface, and checks the LAN NAT, a route
   through the LAN gateway, and that firewall rules neither pile up nor stay
   behind. Then it runs the updater from the image against a throwaway Docker
   engine that uses the containerd image store, like production, through a
   real update, a real rollback, and an install whose running image Docker
   has already forgotten. Every pipeline except a
   passing protected ``main`` pipeline removes its image afterwards, so branch and
   merge request images do not stay on docker02.
6. ``deploy:docker02`` runs automatically on protected ``main``. It validates
   deployment/data paths, installs Compose helpers as ``debian``, repairs the
   runtime data ownership, checks the image ID again and starts that image
   without building or pulling.
7. ``smoke:docker02`` requires Docker health ``healthy``, verifies the running
   image and release version, checks a loopback HTTP/HTTPS endpoint, and
   rejects app-critical files owned by ``gitlab-runner``. It then starts the same
   image once more with empty data, as a first install does, and checks that it
   serves HTTPS with a self-signed certificate and redirects plain HTTP there,
   before removing that container. Once the smoke test passes it purges unused images and build cache on docker02 and logs disk usage
   before and after. Volumes and stopped containers are never pruned.
8. ``publish:github`` becomes available after the docker02 smoke test succeeds. It
   pushes ``main`` and the ``vX.Y.Z`` release tag, uses an
   allowlisted HTTPS repository, refuses divergent/non-fast-forward
   publication, never force-pushes, and obtains its token only through
   ``GIT_ASKPASS``.
9. Production on docker03 is then updated from **Settings > Updates** in its own
    web UI. The updater container builds the tagged release from GitHub, swaps
    the container, and restores the previous one by itself if the new one does
    not become healthy.
10. ``rollback:production`` is a manual emergency job. Play it on the ``main``
    pipeline of the commit to go back to. It builds that commit on docker03 under
    the image name production already runs (``arpvpn:local``), recreates ARPVPN
    and ``arpvpn-updater`` from it without touching the checkout in the
    deployment path, runs the smoke test, and removes the untagged previous image
    and build cache. If the health check fails the job log shows the container's
    last log lines.

Required protected variables
----------------------------

All values belong in the private GitLab project. Do not add them to repository
files. Paths and URLs do not need masking but must be protected. The GitHub token
must be both protected and masked.

Docker02 development:

* ``STAGING_DEPLOY_PATH``
* ``STAGING_DATA_FOLDER`` (must be inside ``STAGING_DEPLOY_PATH``)
* ``STAGING_ENV_FILE``
* ``STAGING_CONTAINER_NAME``
* ``STAGING_COMPOSE_PROJECT``
* ``STAGING_HTTP_PORT``
* ``STAGING_HTTPS_PORT``
* ``STAGING_URL``
* ``STAGING_HEALTH_URL`` (loopback HTTP/HTTPS only)

Docker03 production:

* ``PROD_DEPLOY_PATH``
* ``PROD_DATA_FOLDER`` (must be inside ``PROD_DEPLOY_PATH``)
* ``PROD_ENV_FILE``
* ``PROD_CONTAINER_NAME``
* ``PROD_COMPOSE_PROJECT``
* ``PROD_HTTP_PORT``
* ``PROD_HTTPS_PORT``
* ``PROD_URL``
* ``PROD_HEALTH_URL`` (loopback HTTP/HTTPS only)

Publication:

* ``GITHUB_PAT``: the global (instance level) GitLab CI variable holding the
  GitHub token. ``publish:github`` is the only job that uses it. Rotate the token
  there; the project no longer keeps its own copy.

The pipeline does not log in to any container registry.

Operational safeguards
----------------------

Development and production use separate resource groups, preventing overlapping
host-network deployments. Deployment paths are canonicalized and restricted to
approved host path classes, runtime data must remain under the deployment path,
and only the fixed ``debian`` service user performs deployment-path work.

Production is never automatic. To release, allow all development and security
jobs to finish, verify the docker02 application behavior, then run
``publish:github`` manually. Once the release tag is on GitHub, open
**Settings > Updates** on docker03, press **Check now**, and install the new
version. If the update fails, the updater restores the previous container and the
Updates tab shows the log.
