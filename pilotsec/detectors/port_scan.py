"""Détection de scan de ports : une IP sonde beaucoup de ports différents en peu de temps."""
from __future__ import annotations

from collections import defaultdict, deque

from pilotsec.models import Alert, PacketInfo, Severity

# Limite mémoire : un attaquant ne peut pas faire grossir indéfiniment l'historique d'une IP.
MAX_PROBES_PER_IP = 5_000


class PortScanDetector:
    attack_type = "scan_de_ports"

    def __init__(self, port_threshold: int = 20, window_seconds: float = 10.0) -> None:
        if port_threshold < 2:
            raise ValueError("port_threshold doit être >= 2")
        self.port_threshold = port_threshold
        self.window_seconds = window_seconds
        # IP source -> [(horodatage, port destination), ...]
        self._probes: dict[str, deque[tuple[float, int]]] = defaultdict(
            lambda: deque(maxlen=MAX_PROBES_PER_IP)
        )

    def process_packet(self, pkt: PacketInfo) -> Alert | None:
        if pkt.dst_port is None:
            return None
        if not (pkt.is_tcp_probe or pkt.protocol == "UDP"):
            return None

        probes = self._probes[pkt.src_ip]
        probes.append((pkt.timestamp, pkt.dst_port))
        self._expire(probes, pkt.timestamp)

        ports = {port for _, port in probes}
        if len(ports) < self.port_threshold:
            return None

        # Alerte levée : on repart de zéro pour cette IP.
        del self._probes[pkt.src_ip]
        sample = sorted(ports)[:15]
        return Alert(
            timestamp=pkt.timestamp,
            attack_type=self.attack_type,
            src_ip=pkt.src_ip,
            severity=Severity.MEDIUM,
            description=(
                f"Scan de ports : {len(ports)} ports différents sondés "
                f"en moins de {self.window_seconds:g} s"
            ),
            details={
                "ports_count": len(ports),
                "ports_sample": sample,
                "target": pkt.dst_ip,
                "protocol": pkt.protocol,
            },
        )

    def _expire(self, probes: deque[tuple[float, int]], now: float) -> None:
        limit = now - self.window_seconds
        while probes and probes[0][0] < limit:
            probes.popleft()

    def tracked_ips(self) -> int:
        return len(self._probes)
