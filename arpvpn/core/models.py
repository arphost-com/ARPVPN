import http
import ipaddress
import os
import re
from logging import info, warning, error, debug
from secrets import randbelow
from shutil import which
from subprocess import PIPE, run  # nosec B404 - local command execution for interface status checks
from time import sleep
from typing import Dict, Any, Type, List, Mapping
from uuid import uuid4 as gen_uuid

from coolname import generate_slug
from yamlable import YamlAble, yaml_info, Y

from arpvpn.common.models.enhanced_dict import EnhancedDict, V, K
from arpvpn.common.utils.file import write_lines
from arpvpn.common.utils.system import Command, try_makedir
from arpvpn.core.exceptions import WireguardError
from arpvpn.core.utils.wireguard import get_wg_interface_status


@yaml_info(yaml_tag='interface')
class Interface(YamlAble):
    MIN_PORT_NUMBER = 50000
    MAX_PORT_NUMBER = 65535

    MIN_NAME_LENGTH = 2
    MAX_NAME_LENGTH = 15
    REGEX_NAME = rf"^[a-z][a-z\-_0-9]{{{MIN_NAME_LENGTH - 1},{MAX_NAME_LENGTH - 1}}}$"
    REGEX_IPV4_PARTIAL = r"([1-9]|[1-9]\d|1\d{2}|2[0-4]\d|25[0-5])(\.(\d|[1-9]\d|1\d{2}|2[0-4]\d|25[0-5])){3}"
    REGEX_IPV4 = f"^{REGEX_IPV4_PARTIAL}$"
    REGEX_IPV4_CIDR = rf"^{REGEX_IPV4_PARTIAL}/(3[0-2]|[1-2]\d|\d)$"

    @property
    def wg_quick_bin(self):
        from arpvpn.core.config.wireguard import config
        return config.wg_quick_bin

    def __init__(self, name: str, description: str, gw_iface: str, ipv4_address: str, listen_port: int, auto: bool,
                 on_up: List[str], on_down: List[str], uuid: str = "", private_key: str = "",
                 public_key: str = "", peers: "PeerDict" = None, tenant_id: str = ""):
        self.name = name
        self.gw_iface = gw_iface
        self.description = description
        self.ipv4_address = ipv4_address
        self.listen_port = listen_port
        self.auto = auto
        self.on_up = on_up
        self.on_down = on_down
        self.tenant_id = str(tenant_id or "").strip() or None
        self.uuid = uuid or gen_uuid().hex
        self.peers = peers or PeerDict()
        for peer in self.peers.values():
            peer.interface = self
        from arpvpn.core.utils.wireguard import generate_privkey, generate_pubkey
        from arpvpn.core.config.wireguard import config
        self.conf_file = f"{os.path.join(config.interfaces_folder, self.name)}.conf"
        self.private_key = private_key or generate_privkey()
        if not private_key:
            warning("Generating new public key because no private key was provided.")
            self.public_key = generate_pubkey(self.private_key)
        else:
            self.public_key = public_key or generate_pubkey(self.private_key)

    def __to_yaml_dict__(self) -> Dict[str, Any]:
        """ Called when you call yaml.dump()"""
        return {
            "uuid": self.uuid,
            "name": self.name,
            "description": self.description,
            "gw_iface": self.gw_iface,
            "ipv4_address": self.ipv4_address,
            "listen_port": self.listen_port,
            "private_key": self.private_key,
            "public_key": self.public_key,
            "auto": self.auto,
            "on_up": self.on_up,
            "on_down": self.on_down,
            "tenant_id": self.tenant_id,
            "peers": self.peers
        }

    @classmethod
    def __from_yaml_dict__(cls: Type[Y], dct: Dict[str, Any], yaml_tag: str) -> Y:
        """ This optional method is called when you call yaml.load()"""
        uuid = dct["uuid"]
        name = dct["name"]
        description = dct["description"]
        gw_iface = dct["gw_iface"]
        ipv4_address = dct["ipv4_address"]
        listen_port = dct["listen_port"]
        private_key = dct["private_key"]
        public_key = dct["public_key"]
        auto = dct["auto"]
        on_up = dct.get("on_up", [])
        on_down = dct.get("on_down", [])
        tenant_id = dct.get("tenant_id", "")
        peers = dct.get("peers", None)
        iface = Interface(name=name, description=description, gw_iface=gw_iface, ipv4_address=ipv4_address,
                          listen_port=listen_port, auto=auto, uuid=uuid, private_key=private_key,
                          public_key=public_key, on_up=on_up, on_down=on_down, peers=peers, tenant_id=tenant_id)
        return iface

    @classmethod
    def default_forwarding_commands(cls, name: str, gateway_iface: str, iptables_bin: str) -> tuple[List[str], List[str]]:
        on_up = [
            f"{iptables_bin} -I FORWARD -i {name} -j ACCEPT",
            f"{iptables_bin} -I FORWARD -o {name} -j ACCEPT",
            f"{iptables_bin} -t nat -I POSTROUTING -o {gateway_iface} -j MASQUERADE",
            f"{iptables_bin} -t mangle -I FORWARD -i {name} -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
            f"{iptables_bin} -t mangle -I FORWARD -o {name} -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
        ]
        on_down = [
            f"{iptables_bin} -D FORWARD -i {name} -j ACCEPT",
            f"{iptables_bin} -D FORWARD -o {name} -j ACCEPT",
            f"{iptables_bin} -t nat -D POSTROUTING -o {gateway_iface} -j MASQUERADE",
            f"{iptables_bin} -t mangle -D FORWARD -i {name} -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
            f"{iptables_bin} -t mangle -D FORWARD -o {name} -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
        ]
        return on_up, on_down

    @classmethod
    def managed_mss_clamp_commands(cls, name: str, iptables_bin: str) -> tuple[List[str], List[str]]:
        on_up = [
            f"{iptables_bin} -t mangle -I FORWARD -i {name} -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
            f"{iptables_bin} -t mangle -I FORWARD -o {name} -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
        ]
        on_down = [
            f"{iptables_bin} -t mangle -D FORWARD -i {name} -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
            f"{iptables_bin} -t mangle -D FORWARD -o {name} -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
        ]
        return on_up, on_down

    # ------------------------------------------------------------------
    # Hooks ARPVPN writes into the interface file
    # ------------------------------------------------------------------
    # The interface's own NAT rule only covers its gateway interface, the one
    # with the default route. On a server with a second, private NIC, traffic
    # from VPN clients to that LAN, or to subnets routed through it, left with
    # the client's VPN address, and nothing on the LAN knew the way back.
    IPTABLES_INSERT_RE = re.compile(r"^(?P<bin>\S*iptables\S*)(?P<table>(?:\s+-t\s+\S+)?)\s+-I\s+(?P<rule>[A-Z][A-Za-z0-9_-]*\s+-.*)$")
    IPTABLES_DELETE_RE = re.compile(r"^(?P<bin>\S*iptables\S*)(?P<table>(?:\s+-t\s+\S+)?)\s+-D\s+(?P<rule>[A-Z][A-Za-z0-9_-]*\s+-.*)$")
    MANAGED_ROUTE_RE = re.compile(
        r"^(?P<head>\S*ip\s+route\s+(?:replace|del)\s+\S+\s+via\s+(?P<gateway>\d{1,3}(?:\.\d{1,3}){3}))(?P<tail>\s*\|\|\s*true)?$"
    )
    PRIVATE_NAT_SKIP_PREFIXES = ("lo", "docker", "br-", "veth", "virbr", "wg", "tun", "tap", "tailscale", "zt")

    @classmethod
    def private_lan_interfaces(cls, system_interfaces: Mapping[str, Any], exclude: List[str]) -> List[str]:
        """Physical-looking interfaces of this server that sit on a private IPv4 network."""
        skip = set(exclude)
        found = []
        for name, iface in (system_interfaces or {}).items():
            if name in skip or name.startswith(cls.PRIVATE_NAT_SKIP_PREFIXES):
                continue
            if str(iface.get("operstate", "UP")).upper() == "DOWN":
                continue
            for addr in iface.get("addr_info", []) or []:
                if addr.get("family") != "inet":
                    continue
                try:
                    local = ipaddress.IPv4Address(addr.get("local"))
                except ValueError:
                    continue
                if local.is_private and not local.is_loopback and not local.is_link_local:
                    found.append(name)
                    break
        return sorted(found)

    @staticmethod
    def _system_interfaces() -> Dict[str, Any]:
        try:
            from arpvpn.common.utils.network import get_system_interfaces
            return get_system_interfaces()
        except Exception:
            return {}

    def _lan_nat_commands(self, system_interfaces: Mapping[str, Any]) -> tuple[List[str], List[str]]:
        from arpvpn.core.config.wireguard import config
        on_up, on_down = [], []
        for lan in self.private_lan_interfaces(system_interfaces, exclude=[self.name, self.gw_iface, *self.known_names()]):
            on_up.append(f"{config.iptables_bin} -t nat -I POSTROUTING -o {lan} -j MASQUERADE")
            on_down.append(f"{config.iptables_bin} -t nat -D POSTROUTING -o {lan} -j MASQUERADE")
        return on_up, on_down

    @staticmethod
    def known_names() -> List[str]:
        try:
            return [iface.name for iface in interfaces.values()]
        except Exception:
            return []

    def _managed_hook_commands(self, system_interfaces: Mapping[str, Any] = None) -> tuple[List[str], List[str]]:
        from arpvpn.core.config.wireguard import config
        on_up, on_down = self.managed_mss_clamp_commands(self.name, config.iptables_bin)
        if system_interfaces is None:
            system_interfaces = self._system_interfaces()
        lan_up, lan_down = self._lan_nat_commands(system_interfaces)
        on_up, on_down = on_up + lan_up, on_down + lan_down
        extra_on_up = [command for command in on_up if command not in self.on_up]
        extra_on_down = [command for command in on_down if command not in self.on_down]
        return extra_on_up, extra_on_down

    @classmethod
    def _gateway_device(cls, gateway: str, system_interfaces: Mapping[str, Any]) -> str:
        try:
            gateway_ip = ipaddress.IPv4Address(gateway)
        except ValueError:
            return ""
        for name, iface in (system_interfaces or {}).items():
            if name == "lo":
                continue
            for addr in iface.get("addr_info", []) or []:
                if addr.get("family") != "inet":
                    continue
                try:
                    network = ipaddress.IPv4Interface(f"{addr.get('local')}/{addr.get('prefixlen')}").network
                except ValueError:
                    continue
                if gateway_ip in network:
                    return name
        return ""

    def _names_this_interface(self, rule: str) -> bool:
        return re.search(rf"\s-[io]\s+{re.escape(self.name)}(\s|$)", rule) is not None

    def harden_up_command(self, command: str, system_interfaces: Mapping[str, Any]) -> str:
        """Make a start command safe to run again after a start that failed half way.

        wg-quick removes the interface when a PostUp command fails, but it never
        runs PostDown, so firewall rules added before the failure stayed and
        every retry added another copy. A rule that names this interface belongs
        to it alone, so it is only inserted when it is not there yet. A rule
        without the name, like NAT on the gateway interface, may be shared with
        another VPN interface and keeps one copy per interface.
        """
        text = str(command or "").strip()
        match = self.IPTABLES_INSERT_RE.match(text)
        if match:
            if not self._names_this_interface(match.group("rule")):
                return text
            base = f"{match.group('bin')}{match.group('table')}"
            return f"{base} -C {match.group('rule')} 2>/dev/null || {text}"
        return self._pin_route_device(text, system_interfaces)

    def harden_down_command(self, command: str, system_interfaces: Mapping[str, Any]) -> str:
        """On stop, remove every copy of a firewall rule that names this interface."""
        text = str(command or "").strip()
        match = self.IPTABLES_DELETE_RE.match(text)
        if match:
            if not self._names_this_interface(match.group("rule")):
                return text
            return f"while {text} 2>/dev/null; do :; done"
        return self._pin_route_device(text, system_interfaces)

    @classmethod
    def _pin_route_device(cls, text: str, system_interfaces: Mapping[str, Any]) -> str:
        # Naming the device and "onlink" lets a managed route go in even when the
        # server's own connected route for the gateway's network is missing.
        match = cls.MANAGED_ROUTE_RE.match(text)
        if not match:
            return text
        device = cls._gateway_device(match.group("gateway"), system_interfaces)
        if not device:
            return text
        if " route replace " in f" {match.group('head')} ":
            return f"{match.group('head')} dev {device} onlink{match.group('tail') or ''}"
        return f"{match.group('head')} dev {device}{match.group('tail') or ''}"

    def generate_conf(self) -> str:
        """Generate the wireguard configuration for this interface."""
        system_interfaces = self._system_interfaces()
        iface = ("[Interface]\n"
                 f"PrivateKey = {self.private_key}\n"
                 f"Address = {self.ipv4_address}\n"
                 f"ListenPort = {self.listen_port}\n")
        managed_on_up, managed_on_down = self._managed_hook_commands(system_interfaces)
        # Routes go first. They are the commands that can be refused, and a
        # start that stops there has not added any firewall rule yet.
        up_commands = list(self.on_up) + managed_on_up
        up_commands = ([cmd for cmd in up_commands if self.MANAGED_ROUTE_RE.match(str(cmd).strip())]
                       + [cmd for cmd in up_commands if not self.MANAGED_ROUTE_RE.match(str(cmd).strip())])
        for cmd in up_commands:
            iface += f"PostUp = {self.harden_up_command(cmd, system_interfaces)}\n"
        for cmd in list(self.on_down) + managed_on_down:
            iface += f"PostDown = {self.harden_down_command(cmd, system_interfaces)}\n"

        peers = ""
        for peer in self.peers.values():
            if not peer.enabled:
                continue
            peers += (f"\n[Peer]\n"
                      f"PublicKey = {peer.public_key}\n"
                      f"AllowedIPs = {', '.join(peer.server_allowed_ips)}\n")
        return iface + peers

    def save(self):
        """Store the current wireguard configuration for this interface in the file system."""
        debug(f"Saving configuration of interface {self.name} to {self.conf_file}...")
        try_makedir(os.path.dirname(self.conf_file))
        # The file holds the interface private key; wg-quick reads it as root.
        write_lines(self.generate_conf(), self.conf_file, mode=0o600)
        debug("Configuration saved!")

    @property
    def is_up(self):
        ip_bin = which("ip")
        if not ip_bin:
            return False
        try:
            result = run(
                [ip_bin, "link", "show", "dev", self.name],  # nosec B603 - fixed argv, interface name is validated upstream
                stdout=PIPE,
                stderr=PIPE,
                text=True,
                check=False,
            )
        except FileNotFoundError:
            # If `ip` is unavailable in the current runtime, treat interface as down.
            return False
        return result.returncode == 0

    @property
    def is_down(self):
        return not self.is_up

    @property
    def status(self):
        return get_wg_interface_status(self.name)

    def up(self):
        info(f"Starting interface {self.name}...")
        if self.is_up:
            warning(f"Unable to bring {self.name} up: already up.")
            return
        self.save()
        result = Command(f"{self.wg_quick_bin} up {self.conf_file}").run_as_root()
        if result.successful:
            info(f"Interface {self.name} started.")
        else:
            error(f"Failed to start interface {self.name}: code={result.code} | err={result.err} | out={result.output}")
            raise WireguardError(result.err)

    def down(self):
        info(f"Stopping interface {self.name}...")
        if self.is_down:
            info(f"Interface {self.name} is already down.")
            return
        from arpvpn.core.config.traffic import config
        if config.enabled:
            config.driver.save_data()
        result = Command(f"{self.wg_quick_bin} down {self.conf_file}").run_as_root()
        if result.successful:
            info(f"Interface {self.name} stopped.")
        else:
            error(f"Failed to stop interface {self.name}: code={result.code} | err={result.err} | out={result.output}")
            raise WireguardError(result.err)

    def apply(self):
        self.down()
        self.save()
        self.up()

    def restart(self):
        self.down()
        sleep(1)
        self.up()

    def remove(self):
        self.down()
        self.peers.clear()
        if os.path.exists(self.conf_file):
            os.remove(self.conf_file)
        del interfaces[self.uuid]
        interfaces.sort()

    def edit(self, name: str, description: str, ipv4_address: str,
             port: int, gw_iface: str, auto: bool, on_up: List[str], on_down: List[str], tenant_id: str = ""):
        self.name = name
        self.gw_iface = gw_iface
        self.description = description
        self.ipv4_address = ipv4_address
        self.listen_port = port
        self.auto = auto
        self.on_up = on_up
        self.on_down = on_down
        self.tenant_id = str(tenant_id or "").strip() or None
        from arpvpn.core.config.wireguard import config
        self.conf_file = f"{os.path.join(config.interfaces_folder, self.name)}.conf"

    def add_peer(self, peer: "Peer"):
        peer.tenant_id = str(getattr(peer, "tenant_id", "") or "").strip() or self.tenant_id
        self.peers[peer.uuid] = peer
        self.peers.sort()

    @classmethod
    def generate_valid_name(cls) -> str:
        name = generate_slug(2)[:cls.MAX_NAME_LENGTH]
        for iface in interfaces.values():
            if iface.name == name:
                return cls.generate_valid_name()
        return name

    @classmethod
    def is_name_valid(cls, name: str) -> bool:
        return re.match(cls.REGEX_NAME, name) is not None

    @classmethod
    def is_name_in_use(cls, name: str, interface: "Interface") -> bool:
        iface = interfaces.get_value_by_attr("name", name)
        if iface:
            if iface == interface:
                return False
            return True

    @classmethod
    def is_ip_in_use(cls, ip: str, interface_to_exclude: "Interface" = None) -> bool:
        ip = ip.split("/")[0]
        for iface in filter(lambda i: i != interface_to_exclude, interfaces.values()):
            if iface.ipv4_address.split("/")[0] == ip:
                return True
        for peer in get_all_peers().values():
            if peer.ipv4_address.split("/")[0] == ip:
                return True
        return False

    @classmethod
    def is_network_in_use(cls, interface: ipaddress.IPv4Interface, interface_to_exclude: "Interface" = None) -> bool:
        for iface in filter(lambda i: i != interface_to_exclude, interfaces.values()):
            if interface in ipaddress.IPv4Interface(iface.ipv4_address).network:
                return True
        return False

    @classmethod
    def is_port_in_use(cls, port: int, interface_to_exclude: "Interface" = None) -> bool:
        for iface in filter(lambda i: i != interface_to_exclude, interfaces.values()):
            if iface.listen_port == port:
                return True
        return False

    @classmethod
    def get_unused_port(cls) -> int:
        tries = 100
        for i in range(0, tries):
            port = Interface.MIN_PORT_NUMBER + randbelow(Interface.MAX_PORT_NUMBER - Interface.MIN_PORT_NUMBER + 1)
            if not Interface.is_port_in_use(port):
                return port
        raise WireguardError(f"Unable to obtain a free port (tried {tries} times)", http.HTTPStatus.BAD_REQUEST)


@yaml_info(yaml_tag='peer')
class Peer(YamlAble):
    MODE_CLIENT = "client"
    MODE_SITE_TO_SITE = "site_to_site"
    MODES = (MODE_CLIENT, MODE_SITE_TO_SITE)

    MIN_NAME_LENGTH = 2
    MAX_NAME_LENGTH = 64
    REGEX_NAME = rf"^[a-zA-Z][\w\-. ]{{{MIN_NAME_LENGTH - 1},{MAX_NAME_LENGTH - 1}}}$"

    def __init__(self, name: str, description: str, ipv4_address: str, nat: bool, interface: Interface, dns1: str,
                 uuid: str = "", private_key: str = "", public_key: str = "", dns2: str = None,
                 mode: str = MODE_CLIENT, site_to_site_subnets: List[str] = None, full_tunnel: bool = False,
                 tenant_id: str = "", owner_user_id: str = "", enabled: bool = True):
        self.name = name
        self.description = description
        self.ipv4_address = ipv4_address
        self.nat = nat
        self.full_tunnel = bool(full_tunnel)
        self.interface = interface
        self.dns1 = dns1
        self.dns2 = dns2
        self.tenant_id = str(tenant_id or "").strip() or None
        self.owner_user_id = str(owner_user_id or "").strip() or None
        self.enabled = bool(enabled)
        if self.is_mode_valid(mode):
            self.mode = mode
        else:
            warning(f"Invalid peer mode '{mode}', using '{self.MODE_CLIENT}' instead.")
            self.mode = self.MODE_CLIENT
        self.site_to_site_subnets = self.parse_site_to_site_subnets(site_to_site_subnets or [])
        self.uuid = uuid or gen_uuid().hex
        from arpvpn.core.utils.wireguard import generate_privkey, generate_pubkey
        self.private_key = private_key or generate_privkey()
        if not private_key:
            warning("Generating new public key because no private key was provided.")
            self.public_key = generate_pubkey(self.private_key)
        else:
            self.public_key = public_key or generate_pubkey(self.private_key)

    @property
    def endpoint(self):
        from arpvpn.core.config.wireguard import config
        return f"{config.endpoint}:{self.interface.listen_port}"

    @property
    def is_site_to_site(self) -> bool:
        return self.mode == self.MODE_SITE_TO_SITE

    @property
    def tunnel_ipv4(self) -> str:
        try:
            return str(ipaddress.IPv4Interface(self.ipv4_address).ip)
        except ValueError:
            return self.ipv4_address.split("/")[0]

    @property
    def server_allowed_ips(self) -> List[str]:
        allowed_ips = [f"{self.tunnel_ipv4}/32"]
        if self.is_site_to_site:
            allowed_ips.extend(self.site_to_site_subnets)
        return allowed_ips

    @property
    def download_allowed_ips(self) -> str:
        if self.is_site_to_site:
            if self.full_tunnel:
                return "0.0.0.0/0"
            if not self.interface:
                return "0.0.0.0/0"
            return str(ipaddress.IPv4Interface(self.interface.ipv4_address).network)
        return "0.0.0.0/0"

    @classmethod
    def is_mode_valid(cls, mode: str) -> bool:
        return mode in cls.MODES

    @staticmethod
    def parse_site_to_site_subnets(data: Any) -> List[str]:
        if not data:
            return []
        if isinstance(data, list):
            chunks = data
        else:
            chunks = re.split(r"[,\n]", str(data))

        subnets = []
        for chunk in chunks:
            subnet = str(chunk).strip()
            if not subnet:
                continue
            normalized = str(ipaddress.IPv4Network(subnet, strict=False))
            if normalized not in subnets:
                subnets.append(normalized)
        return subnets

    def __to_yaml_dict__(self) -> Dict[str, Any]:
        """ Called when you call yaml.dump()"""
        return {
            "uuid": self.uuid,
            "name": self.name,
            "description": self.description,
            "ipv4_address": self.ipv4_address,
            "private_key": self.private_key,
            "public_key": self.public_key,
            "nat": self.nat,
            "full_tunnel": self.full_tunnel,
            "dns1": self.dns1,
            "dns2": self.dns2,
            "mode": self.mode,
            "site_to_site_subnets": self.site_to_site_subnets,
            "tenant_id": self.tenant_id,
            "owner_user_id": self.owner_user_id,
            "enabled": self.enabled,
        }

    @classmethod
    def __from_yaml_dict__(cls: Type[Y], dct: Dict[str, Any], yaml_tag: str) -> Y:
        """ This optional method is called when you call yaml.load()"""
        uuid = dct["uuid"]
        name = dct["name"]
        description = dct["description"]
        ipv4_address = dct["ipv4_address"]
        private_key = dct["private_key"]
        public_key = dct["public_key"]
        nat = dct["nat"]
        full_tunnel = dct.get("full_tunnel", False)
        dns1 = dct["dns1"]
        dns2 = dct.get("dns2", "")
        mode = dct.get("mode", cls.MODE_CLIENT)
        site_to_site_subnets = dct.get("site_to_site_subnets", [])
        tenant_id = dct.get("tenant_id", "")
        owner_user_id = dct.get("owner_user_id", "")
        enabled = dct.get("enabled", True)
        return Peer(name=name, description=description, interface=None, ipv4_address=ipv4_address, nat=nat, uuid=uuid,
                    private_key=private_key, public_key=public_key, dns1=dns1, dns2=dns2, mode=mode,
                    site_to_site_subnets=site_to_site_subnets, full_tunnel=full_tunnel,
                    tenant_id=tenant_id, owner_user_id=owner_user_id, enabled=enabled)

    def generate_conf(self) -> str:
        """Generate a wireguard configuration file suitable for this client."""

        iface = f"[Interface]\n" \
                f"PrivateKey = {self.private_key}\n"
        iface += f"Address = {self.ipv4_address}\n"
        if self.dns1:
            iface += f"DNS = {self.dns1}"
            if self.dns2:
                iface += f", {self.dns2}\n"
            else:
                iface += "\n"
        peer = f"\n[Peer]\n" \
               f"PublicKey = {self.interface.public_key}\n" \
               f"AllowedIPs = {self.download_allowed_ips}\n" \
               f"Endpoint = {self.endpoint}\n"
        if self.nat:
            peer += "PersistentKeepalive = 25\n"

        return iface + peer

    def edit(self, name: str, description: str, ipv4_address: str, interface: Interface, dns1: str, dns2: str,
             nat: bool, mode: str = MODE_CLIENT, site_to_site_subnets: List[str] = None, full_tunnel: bool = False,
             tenant_id: str = "", owner_user_id: str = "", enabled: bool = True):
        self.remove()
        self.name = name
        self.description = description
        self.ipv4_address = ipv4_address
        self.interface = interface
        self.interface.add_peer(self)
        self.dns1 = dns1
        self.dns2 = dns2
        self.nat = nat
        self.full_tunnel = bool(full_tunnel)
        self.mode = mode if self.is_mode_valid(mode) else self.MODE_CLIENT
        self.site_to_site_subnets = self.parse_site_to_site_subnets(site_to_site_subnets or [])
        self.tenant_id = str(tenant_id or "").strip() or None
        self.owner_user_id = str(owner_user_id or "").strip() or None
        self.enabled = bool(enabled)

    def remove(self):
        if self.uuid not in self.interface.peers:
            return
        del self.interface.peers[self.uuid]
        self.interface.peers.sort()

    @classmethod
    def is_ip_in_use(cls, ip: str, peer_to_exclude: "Peer" = None) -> bool:
        ip = ip.split("/")[0]
        for iface in interfaces.values():
            if iface.ipv4_address.split("/")[0] == ip:
                return True
        for peer in filter(lambda p: p != peer_to_exclude, get_all_peers().values()):
            if peer.ipv4_address.split("/")[0] == ip:
                return True
        return False

    @classmethod
    def generate_valid_name(cls) -> str:
        name = generate_slug(2)[:cls.MAX_NAME_LENGTH]
        for iface in interfaces.values():
            if iface.name == name:
                return cls.generate_valid_name()
        return name

    @classmethod
    def is_name_valid(cls, name: str) -> bool:
        return re.match(cls.REGEX_NAME, name) is not None


@yaml_info(yaml_tag='interfaces')
class InterfaceDict(EnhancedDict, YamlAble, Mapping[K, V]):
    @classmethod
    def __from_yaml_dict__(cls: Type[Y], dct: Dict[str, Any], yaml_tag: str) -> Y:
        i = InterfaceDict()
        i.update(dct)
        i.sort()
        return i

    def __to_yaml_dict__(self) -> Dict[str, Any]:
        return self

    def sort(self, order_by=lambda pair: pair[1].name):
        super(InterfaceDict, self).sort(order_by)


@yaml_info(yaml_tag='peers')
class PeerDict(EnhancedDict, YamlAble, Mapping[K, V]):
    @classmethod
    def __from_yaml_dict__(cls: Type[Y], dct: Dict[str, Any], yaml_tag: str) -> Y:
        p = PeerDict()
        p.update(dct)
        p.sort()
        return p

    def __to_yaml_dict__(self) -> Dict[str, Any]:
        return self

    def sort(self, order_by=lambda pair: pair[1].name):
        super(PeerDict, self).sort(order_by)


def get_all_peers() -> PeerDict[str, Peer]:
    dct = PeerDict()
    for iface in interfaces.values():
        dct.update(iface.peers)
    return dct


interfaces: InterfaceDict[str, Interface]
interfaces = InterfaceDict()
