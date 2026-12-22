"""Liste blanche : adresses IP ou réseaux (CIDR) jamais signalés ni bloqués."""
from __future__ import annotations

import ipaddress
from collections.abc import Iterable

DEFAULT_ENTRIES = ("127.0.0.0/8", "::1")


def normalize_ip(value: str) -> str:
    """Renvoie l'IP sous forme canonique, ou lève ValueError si ce n'est pas une IP."""
    return str(ipaddress.ip_address(value.strip()))


class Whitelist:
    def __init__(self, entries: Iterable[str] = DEFAULT_ENTRIES) -> None:
        self._networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for entry in entries:
            self.add(entry)

    def add(self, entry: str) -> None:
        network = ipaddress.ip_network(entry.strip(), strict=False)  # ValueError si invalide
        if network not in self._networks:
            self._networks.append(network)

    def __contains__(self, ip: object) -> bool:
        try:
            addr = ipaddress.ip_address(str(ip))
        except ValueError:
            return False
        return any(addr.version == net.version and addr in net for net in self._networks)

    def entries(self) -> list[str]:
        return [str(net) for net in self._networks]
