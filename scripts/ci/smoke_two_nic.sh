#!/usr/bin/env bash
# Runs the start and stop commands ARPVPN writes for an interface against a
# real kernel, on a server shaped like docker03: one public NIC and one private
# NIC. Everything happens inside a throwaway container with its own network
# namespace, so the host's routes and firewall are never touched.
set -euo pipefail

: "${ARPVPN_DEPLOY_IMAGE:?}"

docker run --rm -i --cap-add NET_ADMIN --user 0:0 --workdir /var/www/arpvpn \
  --entrypoint /bin/bash "$ARPVPN_DEPLOY_IMAGE" -s <<'INNER'
set -euo pipefail

fail() {
  echo "FAILED: $1" >&2
  { ip -br -4 addr; ip route; iptables -S FORWARD; iptables -t nat -S POSTROUTING; } >&2 || true
  echo "--- start commands" >&2; cat /tmp/up.sh >&2 || true
  exit 1
}
rules() {  # rules <table> <chain> <text>: how many rules in the chain contain the text
  iptables -t "$1" -S "$2" | grep -c -F -- "$3" || true
}

# eth0 is the container's own NIC and plays the internet side. eth1 is the LAN
# with the firewall at 10.10.10.1, and wg0 stands in for the WireGuard interface.
ip link add eth1 type veth peer name eth1-peer
ip link add wg0 type veth peer name wg0-peer
for nic in eth1 eth1-peer wg0 wg0-peer; do ip link set "$nic" up; done
ip addr add 10.10.10.100/24 dev eth1
ip addr add 10.73.203.228/21 dev wg0

PYTHONPATH=/var/www/arpvpn /var/www/arpvpn/venv/bin/python - <<'PY'
import shutil
import tempfile

from arpvpn.common.properties import global_properties

global_properties.workdir = tempfile.mkdtemp(prefix="arpvpn-smoke-")

from arpvpn.core.config.wireguard import config
from arpvpn.core.models import Interface

iptables = config.iptables_bin or shutil.which("iptables")
ip = shutil.which("ip")
on_up, on_down = Interface.default_forwarding_commands("wg0", "eth0", iptables)
iface = Interface(
    name="wg0", description="", gw_iface="eth0", ipv4_address="10.73.203.228/21", listen_port=51820, auto=False,
    on_up=on_up + [f"{ip} route replace 10.10.11.0/24 via 10.10.10.1"],
    on_down=on_down + [f"{ip} route del 10.10.11.0/24 via 10.10.10.1 || true"],
    private_key="unused", public_key="unused",
)
conf = iface.generate_conf().splitlines()
for prefix, path in (("PostUp = ", "/tmp/up.sh"), ("PostDown = ", "/tmp/down.sh")):
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(line[len(prefix):] for line in conf if line.startswith(prefix)) + "\n")
PY

# docker03's state on 2026-12-02: the server's own route for its LAN is gone.
ip route del 10.10.10.0/24 dev eth1

bash -e /tmp/up.sh || fail "the start commands did not all succeed"
ip route show 10.10.11.0/24 | grep -q "via 10.10.10.1 dev eth1" || fail "no route for 10.10.11.0/24 through the LAN firewall"
[ "$(rules nat POSTROUTING '-o eth1 -j MASQUERADE')" = "1" ] || fail "no NAT on the private NIC"
[ "$(rules nat POSTROUTING '-o eth0 -j MASQUERADE')" = "1" ] || fail "no NAT on the public NIC"
[ "$(rules filter FORWARD '-i wg0 -j ACCEPT')" = "1" ] || fail "VPN traffic is not allowed to be forwarded"

# A start that failed half way is followed by a retry without a stop in between.
bash -e /tmp/up.sh || fail "the start commands failed on a retry"
[ "$(rules filter FORWARD '-i wg0 -j ACCEPT')" = "1" ] || fail "forward rules piled up on a retry"
[ "$(rules filter FORWARD '-o wg0 -j ACCEPT')" = "1" ] || fail "forward rules piled up on a retry"
[ "$(rules mangle FORWARD '-i wg0')" = "1" ] || fail "MSS clamp rules piled up on a retry"

bash -e /tmp/down.sh || fail "the stop commands did not all succeed"
[ "$(rules filter FORWARD 'wg0')" = "0" ] || fail "forward rules were left behind after stop"
[ "$(rules mangle FORWARD 'wg0')" = "0" ] || fail "MSS clamp rules were left behind after stop"
[ -z "$(ip route show 10.10.11.0/24)" ] || fail "the managed route was left behind after stop"

echo "Two NIC routing smoke test passed: LAN NAT, route through the LAN firewall, no rule pile-up, clean stop."
INNER
