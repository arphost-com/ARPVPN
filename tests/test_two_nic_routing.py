"""Routing on a server with a public and a private NIC (OpenProject #5240).

docker03 has eth0 on the internet and eth1 on the LAN. VPN clients have to
reach the LAN and the subnets routed through the LAN's firewall without
anything being added on the server or the firewall by hand.
"""
import sys
import tempfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from arpvpn.common.properties import global_properties  # noqa: E402

if not global_properties.workdir:
    global_properties.workdir = tempfile.mkdtemp(prefix="arpvpn-tests-")

from arpvpn.core.config.wireguard import config as wireguard_config  # noqa: E402
from arpvpn.core.models import Interface  # noqa: E402
from arpvpn.web.forms import AddInterfaceForm  # noqa: E402

IPT = "/usr/sbin/iptables"


@pytest.fixture(autouse=True)
def fixed_iptables_path(monkeypatch):
    monkeypatch.setattr(wireguard_config, "iptables_bin", IPT)

TWO_NICS = {
    "lo": {"operstate": "UNKNOWN", "addr_info": [{"family": "inet", "local": "127.0.0.1", "prefixlen": 8}]},
    "eth0": {"operstate": "UP", "addr_info": [{"family": "inet", "local": "104.232.11.200", "prefixlen": 27}]},
    "eth1": {"operstate": "UP", "addr_info": [{"family": "inet", "local": "10.10.10.100", "prefixlen": 24}]},
    "docker0": {"operstate": "DOWN", "addr_info": [{"family": "inet", "local": "172.17.0.1", "prefixlen": 16}]},
    "br-c43325168537": {"operstate": "UP", "addr_info": [{"family": "inet", "local": "172.18.0.1", "prefixlen": 16}]},
    "wg0": {"operstate": "UNKNOWN", "addr_info": [{"family": "inet", "local": "10.73.203.228", "prefixlen": 21}]},
}
ONE_NIC = {name: TWO_NICS[name] for name in ("lo", "eth0")}
ONE_PRIVATE_NIC = {
    "lo": TWO_NICS["lo"],
    "eth0": {"operstate": "UP", "addr_info": [{"family": "inet", "local": "10.10.10.93", "prefixlen": 24}]},
}


def make_interface(on_up=None, on_down=None, name="wg0", gateway="eth0"):
    default_up, default_down = Interface.default_forwarding_commands(name, gateway, IPT)
    return Interface(
        name=name, description="", gw_iface=gateway, ipv4_address="10.73.203.228/21", listen_port=51820,
        auto=False, on_up=default_up + list(on_up or []), on_down=default_down + list(on_down or []),
        private_key="private", public_key="public",
    )


def conf_lines(iface, system_interfaces, monkeypatch, prefix):
    monkeypatch.setattr(Interface, "_system_interfaces", staticmethod(lambda: system_interfaces))
    return [line.split(" = ", 1)[1] for line in iface.generate_conf().splitlines() if line.startswith(prefix)]


def test_private_nic_gets_nat_without_any_manual_hook(monkeypatch):
    iface = make_interface()
    up = conf_lines(iface, TWO_NICS, monkeypatch, "PostUp")
    down = conf_lines(iface, TWO_NICS, monkeypatch, "PostDown")
    assert f"{IPT} -t nat -I POSTROUTING -o eth1 -j MASQUERADE" in up
    assert f"{IPT} -t nat -D POSTROUTING -o eth1 -j MASQUERADE" in down
    assert f"{IPT} -t nat -I POSTROUTING -o eth0 -j MASQUERADE" in up
    # Docker bridges, the VPN interface itself and loopback never get NAT.
    assert not any("-o docker0" in cmd or "-o br-" in cmd or "POSTROUTING -o wg0" in cmd or "-o lo" in cmd
                   for cmd in up)


def test_private_nic_nat_is_not_added_twice_when_the_user_already_has_it(monkeypatch):
    rule = f"{IPT} -t nat -I POSTROUTING -o eth1 -j MASQUERADE"
    iface = make_interface(on_up=[rule], on_down=[rule.replace(" -I ", " -D ")])
    assert conf_lines(iface, TWO_NICS, monkeypatch, "PostUp").count(rule) == 1


@pytest.mark.parametrize("system_interfaces", [ONE_NIC, ONE_PRIVATE_NIC, {}])
def test_single_nic_servers_are_unchanged(monkeypatch, system_interfaces):
    iface = make_interface()
    up = conf_lines(iface, system_interfaces, monkeypatch, "PostUp")
    assert [cmd for cmd in up if "MASQUERADE" in cmd] == [f"{IPT} -t nat -I POSTROUTING -o eth0 -j MASQUERADE"]


def test_private_gateway_interface_is_not_listed_twice(monkeypatch):
    iface = make_interface(gateway="eth1")
    up = conf_lines(iface, TWO_NICS, monkeypatch, "PostUp")
    assert [cmd for cmd in up if "MASQUERADE" in cmd] == [f"{IPT} -t nat -I POSTROUTING -o eth1 -j MASQUERADE"]


def test_managed_route_runs_first_and_is_pinned_to_the_lan_nic(monkeypatch):
    iface = make_interface(on_up=["/usr/bin/ip route replace 10.10.11.0/24 via 10.10.10.1"],
                           on_down=["/usr/bin/ip route del 10.10.11.0/24 via 10.10.10.1 || true"])
    up = conf_lines(iface, TWO_NICS, monkeypatch, "PostUp")
    down = conf_lines(iface, TWO_NICS, monkeypatch, "PostDown")
    # First, so a refused route leaves no firewall rule behind. "onlink" lets it
    # go in even when the server's connected route for 10.10.10.0/24 is missing.
    assert up[0] == "/usr/bin/ip route replace 10.10.11.0/24 via 10.10.10.1 dev eth1 onlink"
    assert "/usr/bin/ip route del 10.10.11.0/24 via 10.10.10.1 dev eth1 || true" in down


def test_route_through_an_unknown_gateway_is_left_as_written(monkeypatch):
    iface = make_interface(on_up=["/usr/bin/ip route replace 192.168.9.0/24 via 192.168.1.1"])
    up = conf_lines(iface, TWO_NICS, monkeypatch, "PostUp")
    assert "/usr/bin/ip route replace 192.168.9.0/24 via 192.168.1.1" in up


def test_rules_naming_the_interface_cannot_pile_up(monkeypatch):
    iface = make_interface()
    up = conf_lines(iface, TWO_NICS, monkeypatch, "PostUp")
    down = conf_lines(iface, TWO_NICS, monkeypatch, "PostDown")
    assert f"{IPT} -C FORWARD -i wg0 -j ACCEPT 2>/dev/null || {IPT} -I FORWARD -i wg0 -j ACCEPT" in up
    assert f"while {IPT} -D FORWARD -i wg0 -j ACCEPT 2>/dev/null; do :; done" in down
    mangle = "FORWARD -o wg0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu"
    assert f"{IPT} -t mangle -C {mangle} 2>/dev/null || {IPT} -t mangle -I {mangle}" in up


def test_shared_nat_rule_keeps_one_copy_per_interface(monkeypatch):
    # Two VPN interfaces can share the NAT rule on eth0. Each adds and removes
    # exactly one copy, so stopping one never breaks the other.
    iface = make_interface()
    up = conf_lines(iface, TWO_NICS, monkeypatch, "PostUp")
    down = conf_lines(iface, TWO_NICS, monkeypatch, "PostDown")
    assert f"{IPT} -t nat -I POSTROUTING -o eth0 -j MASQUERADE" in up
    assert f"{IPT} -t nat -D POSTROUTING -o eth0 -j MASQUERADE" in down


def test_interface_name_match_is_exact(monkeypatch):
    iface = make_interface(on_up=[f"{IPT} -I FORWARD -i wg01 -j ACCEPT", "echo custom"], name="wg0")
    up = conf_lines(iface, TWO_NICS, monkeypatch, "PostUp")
    assert f"{IPT} -I FORWARD -i wg01 -j ACCEPT" in up
    assert "echo custom" in up


# Route list field -----------------------------------------------------------------

def test_route_entries_accept_their_own_gateway():
    parsed = AddInterfaceForm._parse_local_routes_field(
        "10.10.11.0/24\n192.168.50.5/24  via   10.10.10.254, 172.16.0.0/24 VIA 10.10.10.1\n10.10.11.0/24\n"
    )
    assert parsed == [("10.10.11.0/24", ""), ("192.168.50.0/24", "10.10.10.254"), ("172.16.0.0/24", "10.10.10.1")]


@pytest.mark.parametrize("value", ["10.10.11.0/24 via", "10.10.11.0/24 through 10.10.10.1", "not-a-subnet",
                                   "10.10.11.0/24 via not-an-ip", "10.10.11.0/24 via 10.10.10.1 extra"])
def test_bad_route_entries_are_rejected(value):
    with pytest.raises(ValueError):
        AddInterfaceForm._parse_local_routes_field(value)


def test_saved_routes_with_several_gateways_load_back_into_the_form():
    on_up = ["echo keep",
             "/usr/bin/ip route replace 10.10.11.0/24 via 10.10.10.1",
             "/usr/bin/ip route replace 172.16.0.0/24 via 10.10.10.1",
             "/usr/bin/ip route replace 192.168.50.0/24 via 10.10.10.254"]
    on_down = ["/usr/bin/ip route del 10.10.11.0/24 via 10.10.10.1 || true",
               "/usr/bin/ip route del 172.16.0.0/24 via 10.10.10.1 || true",
               "/usr/bin/ip route del 192.168.50.0/24 via 10.10.10.254 || true"]
    up, down, gateway, lines = AddInterfaceForm._strip_managed_local_route_commands(on_up, on_down)
    assert up == ["echo keep"] and down == []
    assert gateway == "10.10.10.1"
    assert lines == ["10.10.11.0/24", "172.16.0.0/24", "192.168.50.0/24 via 10.10.10.254"]


def test_private_lan_detection_ignores_down_and_virtual_interfaces():
    found = Interface.private_lan_interfaces(
        dict(TWO_NICS, eth2={"operstate": "DOWN", "addr_info": [{"family": "inet", "local": "192.168.1.5", "prefixlen": 24}]},
             tailscale0={"operstate": "UP", "addr_info": [{"family": "inet", "local": "10.9.9.9", "prefixlen": 32}]}),
        exclude=["wg0", "eth0"],
    )
    assert found == ["eth1"]
