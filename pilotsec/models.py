"""Structures de données partagées : paquets, événements d'authentification, alertes."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum


class Severity(str, Enum):
    LOW = "faible"
    MEDIUM = "moyenne"
    HIGH = "haute"
    CRITICAL = "critique"

    @property
    def rank(self) -> int:
        return list(Severity).index(self)

    @classmethod
    def parse(cls, value: str) -> "Severity":
        """Accepte « haute » comme « high »."""
        value = value.strip().lower()
        for sev in cls:
            if value in (sev.value, sev.name.lower()):
                return sev
        raise ValueError(f"gravité inconnue : {value}")


@dataclass(frozen=True)
class PacketInfo:
    """Version simplifiée d'un paquet réseau, indépendante de Scapy (facile à tester)."""

    timestamp: float
    src_ip: str
    dst_ip: str
    protocol: str  # "TCP", "UDP", "ICMP" ou "AUTRE"
    src_port: int | None = None
    dst_port: int | None = None
    tcp_flags: str = ""  # ex. "S", "SA", "F", "" (scan NULL)
    icmp_type: int | None = None  # 8 = echo request (ping), 128 en ICMPv6
    payload: bytes = b""  # début des données TCP (pour inspecter le HTTP)

    @property
    def is_tcp_probe(self) -> bool:
        """Paquet TCP sans ACK : SYN, FIN, NULL, XMAS… typiques d'un scan."""
        return self.protocol == "TCP" and "A" not in self.tcp_flags and "R" not in self.tcp_flags


    @property
    def is_syn(self) -> bool:
        return self.protocol == "TCP" and self.tcp_flags == "S"

    @property
    def is_ping(self) -> bool:
        return self.protocol == "ICMP" and self.icmp_type in (8, 128)


@dataclass(frozen=True)
class ArpInfo:
    """Paquet ARP : « l'adresse IP `ip` correspond à l'adresse MAC `mac` »."""

    timestamp: float
    ip: str
    mac: str
    is_reply: bool


@dataclass(frozen=True)
class AuthEvent:
    """Tentative de connexion lue dans un journal (ex. /var/log/auth.log)."""

    timestamp: float
    src_ip: str
    username: str
    service: str
    success: bool


@dataclass(frozen=True)
class Alert:
    timestamp: float
    attack_type: str
    src_ip: str
    severity: Severity
    description: str
    details: dict = field(default_factory=dict, compare=False, hash=False)
    # False quand src_ip n'est pas l'attaquant (ex. usurpation ARP : c'est l'IP usurpée).
    blockable: bool = True

    def to_dict(self) -> dict:
        return {
            "time": datetime.fromtimestamp(self.timestamp, tz=timezone.utc).isoformat(),
            "attack_type": self.attack_type,
            "src_ip": self.src_ip,
            "severity": self.severity.value,
            "description": self.description,
            "details": self.details,
            "blockable": self.blockable,
        }
