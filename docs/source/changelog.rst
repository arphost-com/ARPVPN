Changelog
=========

All notable changes to this project will be documented here.

.. note::
    ARPVPN is adhered to `Semantic Versioning <https://semver.org/>`__.

3.2.10
------

* Settings > Updates no longer shows the result of an update that belongs to
  an earlier install. After a failed in-app update was fixed by updating by
  hand, the tab kept showing the old ``Docker API 404: No such image`` error
  and its log, so the updater looked broken while it was ready. A finished
  update is now only shown while the installed version is the one it started
  from (after a failure) or the one it installed (after a success).

3.2.9
-----

* Fixed in-app updates failing right after the build with ``Docker API 404: No
  such image`` on servers whose Docker uses the containerd image store, the
  default for new Docker 29 installs. When the new build took the image name,
  Docker forgot the image the running container came from, so the updater
  could not read it and could not have rolled back to it. The updater now gives
  the running image a second name (``arpvpn:local-pre-update``) before it
  builds, rolls back from that name, and removes it when the update is done.
  An install that already ran into this has to be updated once by hand with
  ``git pull`` and ``docker/up.sh``, because the update runs the installed
  version's updater.
* The pipeline now runs a real update and a real rollback against a throwaway
  Docker engine with the containerd image store.
* The image build now falls back to the official GitHub mirror of
  wireguard-tools, checked against its own pinned checksum, when
  ``git.zx2c4.com`` fails or sends something that does not match its checksum,
  and retries each source longer. That server was returning intermittent 502
  errors and empty replies, which failed both the pipeline and in-app updates.
  Only an archive that matches its own pinned checksum is ever used.
* The README describes the in-app updater, with a screenshot.

3.2.8
-----

* Routes on the interface page are now rows, each with a subnet and a gateway,
  with an **Add route** button and a remove button per row. The page still
  sends the same two fields as before, so saved interfaces load into the rows
  as they are, and without JavaScript the plain fields still work.
* Fixed form fields turning white with dark text while being edited on the
  dark theme. Bootstrap's focus style replaced the theme's field colors
  everywhere except the login page.

3.2.7
-----

* Fixed in-app updates failing right away with ``failed to resolve source
  metadata for docker.io/library/python:3.14-slim-trixie: no active sessions``.
  The updater asked Docker's builder to look the base image up in the registry
  itself, which on some Docker engines needs a client session the updater never
  opens. It now downloads the base images named in the release's Dockerfile
  first, the same way ``docker pull`` does, and then builds from those. The
  updater that runs an update is the installed version's, so an install on 3.2.6
  or older that hits this error has to be updated by hand once, with ``git pull``
  and ``docker/up.sh`` in its checkout.
* The GitLab pipeline no longer uses a container registry. It builds the image
  on the validation host, checks it by image ID through the scan, deploy and
  smoke steps, and removes images from branch and merge request pipelines when
  they are done. The image promotion step is gone, and the manual production
  rollback rebuilds the chosen commit on the production host.
* VPN clients can reach the private network of a server with two network cards
  without anything being added by hand. A new interface only applied NAT on its
  gateway interface, the one facing the internet, so traffic to the LAN left
  with the client's VPN address and the replies had no way back. Every interface
  now also applies NAT on the server's other private network interfaces.
* "Manage local server routes" takes a gateway per subnet. Add ``via <gateway>``
  to a line, for example ``192.168.50.0/24 via 10.10.10.254``; lines without it
  use the gateway field. The page now says not to list a network the server is
  already on.
* A managed route is added with its interface and ``onlink``, and before the
  firewall rules, so it goes in even when the server's own route for the
  gateway's network is missing, and a route that is refused no longer leaves
  firewall rules behind.
* Firewall rules that name the VPN interface are only added when they are not
  there yet, and stopping the interface removes every copy. A start that failed
  half way used to leave its rules behind, and each retry added another set.

3.2.6
-----

* A first install with ``docker/up.sh`` no longer prints a ``pull access denied``
  error for ``arpvpn:local`` before the build. The updater service uses the image
  the ``arpvpn`` service builds and has no build section of its own, so Compose
  looked for it on Docker Hub first. It was harmless, but it read like a failed
  install. The updater service now has ``pull_policy: never``.
* ``docker/up.sh`` passes the data folder it checked and created on to Compose.
  With an env file that had no ``DATA_FOLDER`` line the script prepared
  ``docker/data`` while Compose mounted ``/srv/arpvpn/data``.
* Hardened the updater's state files. The updater runs as root with the Docker
  socket and writes into a folder the web application's user owns. It set mode
  and owner on those files by path after writing them, so a compromised web
  application could have swapped in a symlink and had the mode and owner of the
  link's target changed. Files are now created exclusively and the mode and
  owner are set on the open file, and the update log is never opened through a
  symlink.
* WireGuard interface files and ``arpvpn.yaml`` are now written readable by the
  application user only. They hold private keys and were created world readable,
  which is what the ``wg0.conf is world accessible`` warning from ``wg-quick``
  was about. Existing files are corrected the next time they are saved.
* "Manage local server routes" now refuses a subnet the server is directly
  connected to, and a gateway that is not on one of the server's own networks.
  A route for the server's own LAN replaced the kernel's route for it, so the
  interface started once and then failed every later start with ``Nexthop has
  invalid gateway``, and stopping it removed the server's route to its LAN.
* A fresh install now serves HTTPS from its first start. With no accounts yet and
  plain HTTP configured, ARPVPN creates a self-signed certificate for the
  server's address, adds the HTTPS listener on 8086 and redirects 8085 to it, so
  the first admin password is never sent in clear text. Set
  ``ARPVPN_FIRST_RUN_HTTPS=0`` behind a TLS reverse proxy. Installs that already
  have accounts are not changed.
* Self-signed certificates for an IP address now carry the address as an IP
  subject alternative name. They used a DNS entry, which browsers never match
  against an IP.

3.2.5
-----

* The request value parsers (JSON body, booleans, integers, emails, roles,
  tenant status, TLS mode and server name, IP and line lists) moved out of
  ``router.py`` into ``arpvpn/web/parsers.py``. ``router.py`` imports them under
  the same names, so behavior does not change. This is the first step in
  splitting the 8,000 line router into smaller modules.
* The two Trivy scan jobs share a resource group, so scans from parallel
  pipelines on docker02 wait for each other instead of failing on Trivy's
  cache lock.

3.2.4
-----

* Fixed ARPVPN failing to start when ``traffic.json`` was empty or cut short. The
  JSON traffic store opened the file for writing, which empties it, before
  writing the new data, so a kill or crash at the wrong moment left an empty
  file, and every later start stopped on it. Saves now go to a temp file that is
  renamed into place, so the old data stays intact until the new data is
  complete. A file that still cannot be read is moved aside as
  ``traffic.json.unreadable-<time>`` and ARPVPN starts with empty traffic
  history instead of stopping.
* ``rollback:production`` now also starts the ``arpvpn-updater`` container, so a
  production install deployed by the pipeline has a working Updates tab.
  docker02 still runs ARPVPN on its own.
* When the pipeline's health check fails, the job log now shows the container's
  last 120 log lines. Before, it only said the container was unhealthy.

3.2.3
-----

* Fixed saving a tenant TLS setting in Let's Encrypt mode with a contact email.
  The request failed with a server error because the email check called a
  function that did not exist. The email is now validated and stored in lower
  case, and a bad address gets a clear error naming the field.
* The pipeline now purges unused images and build cache on docker02 after the
  smoke test passes, and logs disk usage before and after. Volumes and stopped
  containers are left alone, and rollback images still come from the registry.
* The test job now runs flake8's pyflakes checks, which would have caught the
  tenant TLS bug. Unused imports and empty f-strings were cleaned up, and the
  old type comments on the YAML loaders became real annotations.
* The Docker socket test no longer fails on runners with long temp paths.
* The image now applies Debian package updates at build time. The image scan
  found a fixed zlib advisory (CVE-2026-85091) that the upstream Python base
  image had not picked up yet.

3.2.2
-----

* Fixed the Updates tab install failing on Docker 29 within seconds of starting the
  build, with "Syntax error - can't find = in". GitHub release archives carry a
  commit id in a global pax header, and the updater copied it onto every file when
  it repacked the source. Docker's BuildKit then read the wrong file as the
  Dockerfile. The updater now drops those headers.
* Installs running 3.1.0 to 3.2.1 have the old updater, so they need one update by
  hand to reach 3.2.2. After that the Updates tab works.

3.2.1
-----

* Production is no longer deployed by the GitLab pipeline. ``deploy:production``
  is gone and ``publish:github`` now runs after the docker02 smoke test, so the
  release tag reaches GitHub first and production updates itself from
  **Settings > Updates** like any customer install. ``rollback:production`` stays
  as a manual emergency job.
* ``docker/up.sh`` with no arguments now starts the ``arpvpn-updater`` container
  too. It only started ARPVPN before, so Docker Compose installs made with it had
  no working Install button on the Updates tab.

3.2.0
-----

* The web UI is much faster, especially over HTTPS and from far away. uWSGI now
  runs its HTTP/HTTPS router with keep-alive, so the browser reuses one
  connection instead of doing a new TLS handshake for every page, script and
  stylesheet. The worker runs four threads, so one slow page no longer holds
  up every other request. Requests that change settings still run one at a time.
* Existing installs move to the new listener settings by themselves on the
  first start after the update. ARPVPN rewrites ``uwsgi.yaml`` and reloads
  twice, which takes the UI away for a few seconds. Ports and certificates are
  kept.
* Dashboard, Statistics and the peer and interface pages no longer copy the
  whole traffic history on every request. On installs with months of history
  this was most of the time spent building those pages.
* Static files are served under a versioned path and cached by the browser for
  a year. A new release changes the path, so nothing stale is kept.
* The theme choice is rendered into the page instead of fetched from
  ``/api/v1/themes`` on every page load.
* Font Awesome is loaded as a stylesheet instead of the JavaScript build that
  rewrote every icon into SVG after the page loaded.
* ``ARPVPN_HTTP_PORT`` and ``ARPVPN_HTTPS_PORT`` now always win over the ports
  saved in ``arpvpn.yaml``, so saving TLS settings and pressing **Restart app**
  no longer moves the UI to the default ports.
* **Check now** on the Updates tab shows that it is checking and then reports
  the result, instead of looking like nothing happened.

3.1.1
-----

* The ``publish:github`` job now authenticates with the global ``GITHUB_PAT``
  GitLab CI variable instead of a project level ``GITHUB_PUSH_TOKEN`` copy, so
  the GitHub token is rotated in one place. No application changes.

3.1.0
-----

* Added an Updates tab to Settings. It shows the installed version, the newest
  ARPVPN release on GitHub and that release's changelog, and lets an
  administrator install it with one click.
* Added the ``arpvpn-updater`` container to the Docker Compose stack. It holds
  the Docker socket so the web container never does, publishes no ports, drops
  all capabilities except file access to the data folder, and only acts on
  release tags from the ARPVPN GitHub repository. It rebuilds the image from the
  tagged source, replaces the ARPVPN container, and restores the previous
  container automatically if the new one does not become healthy.
* Installs that run a registry image from a deployment pipeline report that
  they are pipeline managed and cannot be updated from the tab.
* The GitHub publication job now also pushes a ``vX.Y.Z`` release tag, which
  is what the Updates tab offers.
* Added ``GET`` and ``POST /api/v1/system/update`` for administrators.

3.0.8
-----

* Updated Pillow to 13.0.0, certifi to 2026.10.23, urllib3 to 2.8.0 and
  Werkzeug to 3.1.9 to clear critical and high advisories reported by the
  repository vulnerability gate. Pillow 13 requires Python 3.11, so the supported Python floor moves from
  3.10 to 3.11. The container image already runs Python 3.14.
* Rewrote the installation guide with Stack Manager, Docker Compose and systemd
  paths, a ports table and host firewall steps, and added Getting started and
  Troubleshooting guides. The README install section now links to them.

3.0.7
-----

* Keep the dashboard focused on operational health by moving all interface and
  peer configuration actions to the dedicated WireGuard management page.
* Propagate WireGuard collector failures and render affected handshake and
  session-traffic values as unavailable instead of false ``never`` and ``0 B``
  readings.
* Render genuine peers without a recorded handshake as ``Never`` rather than
  the ambiguous ``None`` value.

3.0.6
-----

* Load and apply persisted configuration exactly once during application
  startup, before importing request routes, avoiding duplicate configuration
  writes and redundant WireGuard interface apply work.
* Add regression coverage for the single-owner startup initialization order.
* Harden GitHub publication authentication by forcing the allowlisted remote to
  use the non-secret token username, a prompt-insensitive askpass response, and
  an explicit interactive-credential override for GitLab Runner checkouts that
  otherwise suppress askpass execution.

3.0.3
-----

* Preserved legacy ARPVPN Pro mesh route, topology, and VPN-link objects while
  loading and saving existing production configuration.
* Hardened failed-smoke restoration by verifying and reusing the exact locally
  cached previous image when current project credentials cannot pull its older
  registry repository.

3.0.2
-----

* Updated ``cryptography`` and Pillow to patched releases required by the
  blocking repository and image vulnerability gates.
* Removed build-only pip and its vendored package inventory from the final
  runtime image, reducing its attack surface and eliminating vulnerable tooling
  that the application never executes.
* Replaced key-shaped sample configuration values with explicit non-secret
  placeholders so examples cannot be mistaken for deployable credentials.

Pipeline restoration and deployment safety
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

* Restored private GitLab CI/CD as the authoritative test, security, image, and deployment workflow.
* Added blocking repository and container-image security scans on the docker02 runner.
* Added immutable image-digest deployment, strict docker02 health and ownership smoke checks, and post-staging image promotion.
* Added final manual docker03 production deployment with failed-smoke restoration plus an explicit manual rollback job.
* Added a separate final manual, non-force GitHub synchronization job after successful production deployment.

3.0.1
-----

Performance and UX fixes
~~~~~~~~~~~~~~~~~~~~~~~~

* Removed global background RRD prefetching that could monopolize the single request worker.
* Batched RRD sample updates into one ``rrdtool`` call and limited the graph detail page to its selected time window.
* Reused unchanged traffic-history parsing and shared live WireGuard telemetry reads within request bursts.
* Kept optional peer provisioning disabled by default when creating users and limited peer changes to affected interfaces.
* Added create/delete progress feedback and post/redirect/get completion handling for user management.

3.0.0
-----

Major Upgrade
~~~~~~~~~~~~~

* Upgraded the Docker runtime base image to ``python:3.14-slim-trixie``.
* Upgraded core runtime dependencies, including ``cryptography`` 47.0.0 and ``Faker`` 40.15.0.
* Refreshed the Poetry lockfile and exported runtime requirements with Poetry 2.3.4.
* Upgraded documentation tooling to Sphinx 9.1.0 and sphinx-rtd-theme 3.1.0 for Python 3.12+ doc builds.
* Updated the generated Python SDK dependency floor to ``requests>=2.33.1``.
* Validated the upgraded build on docker02 with API contract tests, server tests, Docker image build, and a healthy container smoke test.

1.1.0
-----

What's new
~~~~~~~~~~

* Ban time is now editable and applies to individual IP addresses instead of globally (which makes much more sense).

Fixes
~~~~~

* Fixed a bug with the settings page which caused the display of default/last saved settings everytime the page was reloaded, even though the values were actually being stored in the configuration file and applied.

Docs
~~~~

* Added entry for ban time.

1.0.1
-----

Fixes
~~~~~

* Fixed a bug related to versioning which caused the app to start in dev mode.

Docs
~~~~

* Removed "Versions" empty section from index.


1.0.0
-----

What's new
~~~~~~~~~~

* QR codes! You can scan a QR code to get the WireGuard configuration of any peer or interface.
* Docker is finally here! For now on, there will be official docker images available for every release.
* Display the IP address of the interface to be used when adding or editing a peer.
* Updating the name of an interface also updates all references inside the "On up" and "On down" text areas.
* Delete buttons have been relocated in the Interface and Peer views.

Fixes
~~~~~

* Fixed a bug when updating the username or password which made the "Logged in {time} ago" sign show no time at all.
* Removed the possibility to add peers if there are no WireGuard interfaces.
* Ensured that peers can only be assigned valid, unused and not reserved IP addressed.
* Ensured that peers' IP addresses are in the same network of their interface.
* Ensured that interfaces can only be assigned valid, unused and not reserved IP addressed.
* Ensured that interfaces' cannot be assigned an IP address belonging to a network which already has an interface.
* Fixed a bug when updating an interface's gateway, which only updated one appearance of the previous gateway in the
  "On up" and "On down" text areas.
* Fixed the behaviour of the ``overwrite`` flag regarding the logging settings which was causing to overwrite the log
  file each time the settings were saved instead of every time ARPVPN boots up.

Docs
~~~~

* Improved documentation about the development environment.
* Fixed a bunch of typos.
* Fixed the Traffic Data Driver table.

0.2.0
-----

* Easy first time setup, which automatically detects the location of the required binaries and sets the public IP as endpoint by default.
* Everything in one place: workdir-based architecture.
* Removed option to log to standard output.
* Includes a ready-to-go uWSGI configuration file.
* Removed the ``arpvpn.sample.yaml`` file in favour of the first time setup.
* Settings are now accessible through the side navbar.
