"""Moteur de détection : envoie chaque événement aux détecteurs et diffuse les alertes."""
from __future__ import annotations

import logging
import threading
from collections import deque
from collections.abc import Callable, Iterable

from pilotsec.models import Alert, ArpInfo, AuthEvent, PacketInfo
from pilotsec.whitelist import DEFAULT_ENTRIES, Whitelist

log = logging.getLogger(__name__)

AlertHandler = Callable[[Alert], None]

DEFAULT_WHITELIST = DEFAULT_ENTRIES


class DetectionEngine:
    def __init__(
        self,
        packet_detectors: Iterable = (),
        auth_detectors: Iterable = (),
        arp_detectors: Iterable = (),
        whitelist: Whitelist | Iterable[str] = DEFAULT_WHITELIST,
        cooldown_seconds: float = 60.0,
    ) -> None:
        self.packet_detectors = list(packet_detectors)
        self.auth_detectors = list(auth_detectors)
        self.arp_detectors = list(arp_detectors)
        self.whitelist = whitelist if isinstance(whitelist, Whitelist) else Whitelist(whitelist)
        self.cooldown_seconds = cooldown_seconds
        # Seulement les dernières en mémoire : l'historique complet est en base.
        self.alerts: deque[Alert] = deque(maxlen=1000)
        self.alert_count = 0
        self.suppressed = 0
        self._handlers: list[AlertHandler] = []
        self._last_alert: dict[tuple[str, str], float] = {}
        # La capture réseau et la lecture des journaux tournent dans des threads différents.
        self._lock = threading.Lock()

    def on_alert(self, handler: AlertHandler) -> None:
        self._handlers.append(handler)

    def handle_packet(self, pkt: PacketInfo) -> list[Alert]:
        if pkt.src_ip in self.whitelist:
            return []
        with self._lock:
            found = _collect(d.process_packet(pkt) for d in self.packet_detectors)
            return self._emit_all(found)

    def handle(self, event: PacketInfo | ArpInfo | AuthEvent) -> list[Alert]:
        """Point d'entrée unique (utilisé par la capture réseau)."""
        if isinstance(event, PacketInfo):
            return self.handle_packet(event)
        if isinstance(event, ArpInfo):
            return self.handle_arp(event)
        return self.handle_auth(event)

    def handle_arp(self, arp: ArpInfo) -> list[Alert]:
        # Pas de liste blanche ici : l'IP usurpée est souvent la passerelle, justement en liste blanche.
        with self._lock:
            found = _collect(d.process_arp(arp) for d in self.arp_detectors)
            return self._emit_all(found)

    def handle_auth(self, event: AuthEvent) -> list[Alert]:
        if event.src_ip in self.whitelist:
            return []
        with self._lock:
            found = _collect(d.process_auth(event) for d in self.auth_detectors)
            return self._emit_all(found)

    def _emit_all(self, alerts: list[Alert]) -> list[Alert]:
        emitted = []
        for alert in alerts:
            key = (alert.attack_type, alert.src_ip)
            last = self._last_alert.get(key)
            if last is not None and alert.timestamp - last < self.cooldown_seconds:
                self.suppressed += 1  # même attaque, même IP : on évite le spam
                continue
            self._last_alert[key] = alert.timestamp
            if len(self._last_alert) > 10_000:
                self._forget_old(alert.timestamp)
            self.alerts.append(alert)
            self.alert_count += 1
            emitted.append(alert)
            for handler in self._handlers:
                try:
                    handler(alert)
                except Exception:  # une sortie en panne ne doit pas arrêter la détection
                    log.exception("Erreur dans le gestionnaire d'alertes %r", handler)
        return emitted

    def _forget_old(self, now: float) -> None:
        self._last_alert = {k: t for k, t in self._last_alert.items() if now - t < self.cooldown_seconds}


def _collect(results) -> list[Alert]:
    """Un détecteur renvoie None, une alerte, ou une liste d'alertes."""
    alerts: list[Alert] = []
    for result in results:
        if isinstance(result, Alert):
            alerts.append(result)
        elif result:
            alerts.extend(result)
    return alerts
