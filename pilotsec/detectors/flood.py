"""Détection d'inondation (déni de service) : SYN flood et ping flood."""
from __future__ import annotations

from collections import deque

from pilotsec.models import Alert, PacketInfo, Severity

MAX_TRACKED_IPS = 50_000


class RateCounter:
    """« Au moins N événements en W secondes ? » en temps constant.

    On garde seulement les N derniers horodatages par IP : si le plus ancien des N
    est dans la fenêtre, le seuil est atteint.
    """

    def __init__(self, threshold: int, window: float) -> None:
        self.threshold = threshold
        self.window = window
        self._events: dict[str, deque[float]] = {}

    def hit(self, key: str, now: float) -> bool:
        events = self._events.get(key)
        if events is None:
            if len(self._events) >= MAX_TRACKED_IPS:
                self._forget_old(now)
            events = self._events[key] = deque(maxlen=self.threshold)
        events.append(now)
        if len(events) == self.threshold and now - events[0] <= self.window:
            events.clear()
            return True
        return False

    def _forget_old(self, now: float) -> None:
        self._events = {k: v for k, v in self._events.items() if v and now - v[-1] <= self.window}


class FloodDetector:
    def __init__(self, syn_per_second: int = 200, ping_per_second: int = 100,
                 window_seconds: float = 1.0) -> None:
        self.window = window_seconds
        self._syn = RateCounter(syn_per_second, window_seconds)
        self._ping = RateCounter(ping_per_second, window_seconds)
        self.syn_threshold = syn_per_second
        self.ping_threshold = ping_per_second

    def process_packet(self, pkt: PacketInfo) -> Alert | None:
        # Clé (IP, port) : un SYN flood martèle un port ; un scan rapide en touche beaucoup
        # (c'est le travail du détecteur de scan, pas une inondation).
        if pkt.is_syn and self._syn.hit(f"{pkt.src_ip}|{pkt.dst_port}", pkt.timestamp):
            return self._alert(pkt, "syn_flood", "SYN flood", self.syn_threshold, Severity.HIGH)
        if pkt.is_ping and self._ping.hit(pkt.src_ip, pkt.timestamp):
            return self._alert(pkt, "ping_flood", "Ping flood", self.ping_threshold, Severity.MEDIUM)
        return None

    def _alert(self, pkt, attack_type, label, threshold, severity) -> Alert:
        return Alert(
            timestamp=pkt.timestamp,
            attack_type=attack_type,
            src_ip=pkt.src_ip,
            severity=severity,
            description=f"{label} : au moins {threshold} paquets en {self.window:g} s",
            details={"threshold": threshold, "target": pkt.dst_ip, "port": pkt.dst_port},
        )
