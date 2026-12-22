"""Liste noire : IP malveillantes connues (ex. serveurs de commande de botnets, abuse.ch)."""
from __future__ import annotations

import bisect
import ipaddress
import logging
import os
import urllib.request

from pilotsec.models import Alert, PacketInfo, Severity

log = logging.getLogger(__name__)

# Sources gratuites, fusionnées dans un seul fichier :
#  - Spamhaus DROP : réseaux entiers détournés par des criminels (CIDR, commentaires « ; »)
#  - abuse.ch Feodo Tracker : serveurs de commande de botnets (une IP par ligne)
SOURCES = {
    "spamhaus-drop": "https://www.spamhaus.org/drop/drop.txt",
    "feodo": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
}
MAX_DOWNLOAD = 5 * 1024 * 1024


def parse_blacklist(text: str) -> tuple[set[str], list]:
    """Lit une IP ou un réseau CIDR par ligne ; ignore les commentaires (#, ;) et lignes invalides."""
    ips: set[str] = set()
    networks = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].split(";", 1)[0].strip()
        if not line:
            continue
        try:
            if "/" in line:
                net = ipaddress.ip_network(line, strict=False)
                if net.num_addresses == 1:
                    ips.add(str(net.network_address))
                else:
                    networks.append(net)
            else:
                ips.add(str(ipaddress.ip_address(line)))
        except ValueError:
            log.debug("Ligne ignorée dans la liste noire : %r", raw)
    return ips, networks


def _fetch(url: str, timeout: float) -> str:
    request = urllib.request.Request(url, headers={"User-Agent": "PilotSec-IDS"})
    with urllib.request.urlopen(request, timeout=timeout) as resp:
        data = resp.read(MAX_DOWNLOAD + 1)
    if len(data) > MAX_DOWNLOAD:
        raise ValueError("liste trop volumineuse")
    return data.decode("utf-8", errors="replace")


def download_blacklist(path: str, sources: dict[str, str] = SOURCES, timeout: float = 30) -> dict[str, int]:
    """Télécharge et fusionne les listes dans `path`. Renvoie le nombre d'entrées par source.

    Une source en panne est ignorée ; si toutes échouent, l'ancien fichier est conservé.
    """
    parts, counts = [], {}
    for name, url in sources.items():
        try:
            text = _fetch(url, timeout)
        except (OSError, ValueError) as exc:
            log.warning("Source %s indisponible : %s", name, exc)
            continue
        ips, networks = parse_blacklist(text)
        if ips or networks:
            counts[name] = len(ips) + len(networks)
            parts.append(f"# ===== {name} — {url}\n{text.rstrip()}\n")
    if not counts:
        raise ValueError("aucune source n'a fourni d'IP valide")
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("\n".join(parts))
    os.replace(tmp, path)  # remplacement atomique : jamais de fichier à moitié écrit
    return counts


class BlacklistDetector:
    def __init__(self, ips: set[str] = frozenset(), networks=()) -> None:
        self.ips = set(ips)
        self.networks = list(networks)
        # Réseaux convertis en intervalles d'entiers triés et fusionnés, par version d'IP :
        # une recherche par dichotomie (bisect) au lieu de tester 1 700 réseaux par paquet.
        self._ranges: dict[int, tuple[list[int], list[int]]] = {}
        for version in (4, 6):
            spans = sorted((int(n.network_address), int(n.broadcast_address))
                           for n in self.networks if n.version == version)
            merged: list[list[int]] = []
            for start, end in spans:
                if merged and start <= merged[-1][1] + 1:
                    merged[-1][1] = max(merged[-1][1], end)
                else:
                    merged.append([start, end])
            self._ranges[version] = ([m[0] for m in merged], [m[1] for m in merged])

    @classmethod
    def from_file(cls, path: str) -> "BlacklistDetector":
        with open(path, encoding="utf-8", errors="replace") as f:
            return cls(*parse_blacklist(f.read()))

    def __len__(self) -> int:
        return len(self.ips) + len(self.networks)

    def contains(self, ip: str) -> bool:
        if ip in self.ips:
            return True
        if not self.networks:
            return False
        addr = ipaddress.ip_address(ip)
        starts, ends = self._ranges[addr.version]
        value = int(addr)
        i = bisect.bisect_right(starts, value) - 1
        return i >= 0 and value <= ends[i]

    def process_packet(self, pkt: PacketInfo) -> Alert | None:
        if self.contains(pkt.src_ip):
            return Alert(
                timestamp=pkt.timestamp,
                attack_type="ip_malveillante",
                src_ip=pkt.src_ip,
                severity=Severity.HIGH,
                description=f"Trafic venant d'une IP malveillante connue (liste noire), port {pkt.dst_port}",
                details={"direction": "entrant", "target": pkt.dst_ip, "port": pkt.dst_port},
            )
        if self.contains(pkt.dst_ip):
            # La machine surveillée contacte un serveur malveillant : signe d'infection.
            return Alert(
                timestamp=pkt.timestamp,
                attack_type="connexion_vers_ip_malveillante",
                src_ip=pkt.dst_ip,
                severity=Severity.CRITICAL,
                description=(
                    f"{pkt.src_ip} contacte une IP malveillante connue : "
                    "machine peut-être infectée"
                ),
                details={"direction": "sortant", "local_host": pkt.src_ip, "port": pkt.dst_port},
            )
        return None
