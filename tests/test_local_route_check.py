import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from arpvpn.common.utils.network import check_local_route  # noqa: E402

INTERFACES = {
    "lo": {"addr_info": [{"family": "inet", "local": "127.0.0.1", "prefixlen": 8}]},
    "eth0": {"addr_info": [{"family": "inet", "local": "203.0.113.200", "prefixlen": 27}]},
    "eth1": {"addr_info": [{"family": "inet", "local": "10.10.10.100", "prefixlen": 24},
                           {"family": "inet6", "local": "fe80::1", "prefixlen": 64}]},
}


def test_route_behind_an_on_link_gateway_is_accepted():
    assert check_local_route("192.168.10.0/24", "10.10.10.1", INTERFACES) is None


def test_route_for_a_directly_connected_network_is_rejected():
    # This would overwrite the kernel route for eth1 and then fail on the next start.
    problem = check_local_route("10.10.10.0/24", "10.10.10.1", INTERFACES)
    assert problem and "already directly connected" in problem and "eth1" in problem


def test_gateway_that_is_not_on_link_is_rejected():
    problem = check_local_route("192.168.10.0/24", "192.168.1.1", INTERFACES)
    assert problem and "not on a network" in problem


def test_gateway_that_is_the_servers_own_address_is_rejected():
    problem = check_local_route("192.168.10.0/24", "10.10.10.100", INTERFACES)
    assert problem and "own address" in problem
