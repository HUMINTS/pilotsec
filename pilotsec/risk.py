"""Score de risque par IP et réponse progressive (IPS).

Chaque alerte ajoute des points à l'IP qui l'a causée. Les points perdent la
moitié de leur valeur toutes les heures : une IP qui se calme redescend.
Selon le score : simple alerte, puis blocage 10 min, 1 h, et enfin définitif.
"""
from __future__ import annotations

import logging
import time
from collections.abc import Callable, Iterable

from pilotsec.models import Alert, Severity

log = logging.getLogger(__name__)

HALF_LIFE_SECONDS = 3600
LOOKBACK_SECONDS = 24 * 3600  # au-delà, une alerte ne compte plus (moins de 0,0001 de sa valeur)

POINTS_BY_TYPE = {
    "comportement_anormal": 15,  # l'IA peut se tromper : peu de points à elle seule
    "scan_de_ports": 20,
    "ping_flood": 25,
    "xss": 30,
    "force_brute": 40,
    "injection_sql": 40,
    "syn_flood": 50,
    "ip_malveillante": 60,
    "connexion_apres_force_brute": 100,
    "connexion_vers_ip_malveillante": 100,
}
POINTS_BY_SEVERITY = {Severity.LOW: 5, Severity.MEDIUM: 20, Severity.HIGH: 40, Severity.CRITICAL: 100}

# (score minimal, durée du blocage en s ou None = définitif, nom du niveau) — du plus grave au moins grave
LEVELS = [
    (100, None, "définitif"),
    (60, 3600, "blocage 1 h"),
    (30, 600, "blocage 10 min"),
]
NO_BLOCK = "surveillance"


def points_for(attack_type: str, severity: Severity | str, blockable: bool = True) -> int:
    if not blockable:
        return 0
    if attack_type in POINTS_BY_TYPE:
        return POINTS_BY_TYPE[attack_type]
    if isinstance(severity, str):
        severity = Severity.parse(severity)
    return POINTS_BY_SEVERITY[severity]


def decay(age_seconds: float) -> float:
    return 0.5 ** (max(0.0, age_seconds) / HALF_LIFE_SECONDS)


def compute_scores(alerts: Iterable[dict], now: float) -> dict[str, float]:
    """Score par IP à partir d'alertes de la base (dict avec ts, attack_type, severity, src_ip)."""
    scores: dict[str, float] = {}
    for a in alerts:
        pts = points_for(a["attack_type"], a["severity"], bool(a.get("blockable", True)))
        if pts:
            scores[a["src_ip"]] = scores.get(a["src_ip"], 0.0) + pts * decay(now - a["ts"])
    return scores


def level_for(score: float) -> tuple[float | None, str] | None:
    """Renvoie (durée, nom) du blocage à appliquer, ou None si on se contente d'alerter."""
    for minimum, duration, name in LEVELS:
        if score >= minimum:
            return duration, name
    return None


def level_name(score: float) -> str:
    level = level_for(score)
    return level[1] if level else NO_BLOCK


class RiskResponder:
    """Gestionnaire d'alertes (mode IPS) : calcule le score et bloque selon le niveau.

    À enregistrer APRÈS l'enregistrement en base (store.save_alert) : le score
    est calculé à partir des alertes en base, alerte courante comprise. Ainsi le
    score survit aux redémarrages.
    """

    def __init__(self, blocker, store, clock: Callable[[], float] = time.time) -> None:
        self.blocker = blocker
        self.store = store
        self.clock = clock

    def score(self, ip: str) -> float:
        now = self.clock()
        recent = self.store.alerts_since(now - LOOKBACK_SECONDS, src_ip=ip)
        return compute_scores(recent, now).get(ip, 0.0)

    def __call__(self, alert: Alert) -> None:
        if not alert.blockable:
            return
        score = self.score(alert.src_ip)
        level = level_for(score)
        if level is None:
            log.info("%s : score %.0f, pas de blocage", alert.src_ip, score)
            return
        duration, name = level
        from pilotsec.blocker import BlockError

        try:
            self.blocker.block(
                alert.src_ip,
                reason=f"Score {score:.0f} ({name}) — {alert.description}",
                duration=duration,
                source="auto",
                extend=True,
            )
        except BlockError as exc:
            log.info("Pas de blocage pour %s : %s", alert.src_ip, exc)
