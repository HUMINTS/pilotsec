"""Détection de force brute (SSH, FTP…) à partir des tentatives de connexion."""
from __future__ import annotations

from collections import defaultdict, deque

from pilotsec.models import Alert, AuthEvent, Severity

MAX_FAILURES_PER_IP = 1_000


class BruteForceDetector:
    attack_type = "force_brute"
    compromise_type = "connexion_apres_force_brute"

    def __init__(
        self,
        failure_threshold: int = 5,
        window_seconds: float = 60.0,
        compromise_memory_seconds: float = 600.0,
    ) -> None:
        if failure_threshold < 1:
            raise ValueError("failure_threshold doit être >= 1")
        self.failure_threshold = failure_threshold
        self.window_seconds = window_seconds
        self.compromise_memory_seconds = compromise_memory_seconds
        self._failures: dict[str, deque[tuple[float, str]]] = defaultdict(
            lambda: deque(maxlen=MAX_FAILURES_PER_IP)
        )
        # IP -> horodatage de la dernière force brute détectée
        self._attackers: dict[str, float] = {}

    def process_auth(self, event: AuthEvent) -> Alert | None:
        if event.success:
            return self._check_success(event)

        failures = self._failures[event.src_ip]
        failures.append((event.timestamp, event.username))
        limit = event.timestamp - self.window_seconds
        while failures and failures[0][0] < limit:
            failures.popleft()

        if len(failures) < self.failure_threshold:
            return None

        users = sorted({user for _, user in failures})
        count = len(failures)
        self._attackers[event.src_ip] = event.timestamp
        failures.clear()
        return Alert(
            timestamp=event.timestamp,
            attack_type=self.attack_type,
            src_ip=event.src_ip,
            severity=Severity.HIGH,
            description=(
                f"Force brute {event.service.upper()} : {count} échecs de connexion "
                f"en moins de {self.window_seconds:g} s"
            ),
            details={"failures": count, "usernames": users[:10], "service": event.service},
        )

    def _check_success(self, event: AuthEvent) -> Alert | None:
        """Une connexion réussie juste après une force brute = compte probablement compromis."""
        self._failures.pop(event.src_ip, None)
        attacked_at = self._attackers.pop(event.src_ip, None)
        if attacked_at is None or event.timestamp - attacked_at > self.compromise_memory_seconds:
            return None

        return Alert(
            timestamp=event.timestamp,
            attack_type=self.compromise_type,
            src_ip=event.src_ip,
            severity=Severity.CRITICAL,
            description=(
                f"Connexion {event.service.upper()} RÉUSSIE pour « {event.username} » "
                "après une attaque par force brute : compte probablement compromis"
            ),
            details={"username": event.username, "service": event.service},
        )
