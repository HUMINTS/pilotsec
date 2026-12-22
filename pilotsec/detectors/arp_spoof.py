"""Détection d'usurpation ARP (ARP spoofing, attaque de l'homme du milieu sur le réseau local).

Principe : on retient quelle adresse MAC possède chaque IP. Si une autre MAC
annonce soudain la même IP, quelqu'un se fait probablement passer pour elle
(souvent la passerelle, pour intercepter le trafic).
"""
from __future__ import annotations

from pilotsec.models import Alert, ArpInfo, Severity

IGNORED_IPS = {"0.0.0.0"}  # sondes ARP (détection de conflit d'adresse)


class ArpSpoofDetector:
    attack_type = "usurpation_arp"

    def __init__(self, forget_after_seconds: float = 600.0) -> None:
        # Si la MAC d'origine ne s'est plus manifestée depuis ce délai, on accepte
        # la nouvelle (changement de carte réseau, nouveau bail DHCP…).
        self.forget_after = forget_after_seconds
        self._table: dict[str, tuple[str, float]] = {}  # ip -> (mac, vue la dernière fois)
        self._ips_by_mac: dict[str, set[str]] = {}

    def process_arp(self, arp: ArpInfo) -> Alert | None:
        if arp.ip in IGNORED_IPS:
            return None
        self._ips_by_mac.setdefault(arp.mac, set()).add(arp.ip)

        known = self._table.get(arp.ip)
        if known is None or known[0] == arp.mac or arp.timestamp - known[1] > self.forget_after:
            self._table[arp.ip] = (arp.mac, arp.timestamp)
            return None

        legit_mac = known[0]
        # La MAC de l'attaquant annonce peut-être aussi sa vraie IP : utile pour l'enquête.
        attacker_ips = sorted(self._ips_by_mac.get(arp.mac, set()) - {arp.ip})
        return Alert(
            timestamp=arp.timestamp,
            attack_type=self.attack_type,
            src_ip=arp.ip,
            severity=Severity.HIGH,
            description=(
                f"Usurpation ARP : la MAC {arp.mac} se fait passer pour {arp.ip} "
                f"(MAC légitime {legit_mac})"
            ),
            details={
                "usurped_ip": arp.ip,
                "legit_mac": legit_mac,
                "attacker_mac": arp.mac,
                "attacker_ips": attacker_ips,
            },
            blockable=False,  # src_ip est la victime usurpée, pas l'attaquant
        )
