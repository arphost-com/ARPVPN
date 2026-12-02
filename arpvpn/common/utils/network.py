import ipaddress
import json
from typing import List, Dict, Any, Optional

from arpvpn.common.utils.strings import list_to_str
from arpvpn.common.utils.system import Command
from arpvpn.web.static.assets.resources import EMPTY_FIELD


def get_system_interfaces() -> Dict[str, Any]:
    ifaces = {}
    for iface in json.loads(Command("ip -json address").run().output):
        ifaces[iface["ifname"]] = iface
    return ifaces


def get_default_gateway() -> str:
    return Command("ip route | head -1 | xargs | cut -d ' ' -f 5").run().output


def get_routing_table() -> List[Dict[str, Any]]:
    table = json.loads(Command("ip -json route").run().output)
    for entry in table:
        for key in entry:
            value = entry[key]
            if not value:
                entry[key] = EMPTY_FIELD
            elif isinstance(value, list):
                entry[key] = list_to_str(value)
    return table


def check_local_route(route: str, gateway: str, interfaces: Dict[str, Any]) -> Optional[str]:
    """Say why a managed route cannot work on this server, or return None if it can.

    ``ip route replace <route> via <gateway>`` for a subnet the server is
    directly connected to overwrites the kernel's own route for that subnet.
    After that the gateway is no longer on-link, the next start fails with
    "Nexthop has invalid gateway", and removing the route on stop leaves the
    server with no route to its own network.
    """
    network = ipaddress.IPv4Network(route, strict=False)
    gateway_ip = ipaddress.IPv4Address(gateway)
    gateway_on_link = False
    for name, iface in interfaces.items():
        if name == "lo":
            continue
        for addr in iface.get("addr_info", []) or []:
            if addr.get("family") != "inet":
                continue
            try:
                local = ipaddress.IPv4Interface(f"{addr.get('local')}/{addr.get('prefixlen')}")
            except ValueError:
                continue
            if local.ip in network:
                return (f"{network} is a network this server is already directly connected to on {name} "
                        f"({local}), so it needs no route. Remove it from the list.")
            if local.ip == gateway_ip:
                return f"gateway {gateway_ip} is this server's own address on {name}."
            if gateway_ip in local.network:
                gateway_on_link = True
    if not gateway_on_link:
        return (f"gateway {gateway_ip} is not on a network this server is directly connected to, "
                f"so the route to {network} cannot be added.")
    return None
