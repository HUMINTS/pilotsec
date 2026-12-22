"""Détection d'anomalies par apprentissage automatique (Isolation Forest).

Principe :
1. Apprentissage : pendant un temps donné (ou sur un pcap de trafic normal), on résume
   le trafic de chaque IP par fenêtres de 60 s (nombre de paquets, ports, destinations…).
2. Le modèle Isolation Forest apprend à quoi ressemble ce trafic « normal ».
3. Ensuite, chaque fenêtre qui ne ressemble pas au normal produit une alerte, même si
   aucune règle ne connaît cette attaque.

Attention : si une attaque a lieu pendant l'apprentissage, elle sera apprise comme normale.
"""
from __future__ import annotations

import logging
import math
import os
from dataclasses import dataclass, field

from pilotsec.models import Alert, PacketInfo, Severity

log = logging.getLogger(__name__)

FEATURES = [
    ("paquets", "paquets"),
    ("ports", "ports différents"),
    ("destinations", "destinations différentes"),
    ("part_syn", "part de SYN"),
    ("part_udp", "part d'UDP"),
    ("part_icmp", "part d'ICMP"),
    ("requetes_http", "requêtes HTTP"),
]
MODEL_VERSION = 1
MAX_TRACKED_PER_WINDOW = 20_000
MAX_TRAINING_SAMPLES = 50_000


@dataclass
class WindowStats:
    packets: int = 0
    syn: int = 0
    udp: int = 0
    icmp: int = 0
    http: int = 0
    ports: set = field(default_factory=set)
    destinations: set = field(default_factory=set)

    def add(self, pkt: PacketInfo) -> None:
        self.packets += 1
        self.syn += pkt.is_syn
        self.udp += pkt.protocol == "UDP"
        self.icmp += pkt.protocol == "ICMP"
        self.http += pkt.payload[:8].split(b" ", 1)[0] in (b"GET", b"POST", b"PUT", b"DELETE", b"HEAD")
        if pkt.dst_port is not None and len(self.ports) < 65536:
            self.ports.add(pkt.dst_port)
        if len(self.destinations) < 65536:
            self.destinations.add(pkt.dst_ip)

    def vector(self) -> list[float]:
        n = self.packets
        return [n, len(self.ports), len(self.destinations), self.syn / n, self.udp / n, self.icmp / n, self.http]


def transform(vector: list[float]) -> list[float]:
    """Échelle logarithmique pour les comptes : 10 → 1 000 paquets compte autant que 1 → 100."""
    return [math.log1p(v) if i in (0, 1, 2, 6) else v for i, v in enumerate(vector)]


class AnomalyDetector:
    attack_type = "comportement_anormal"

    def __init__(
        self,
        model_path: str | None = None,
        window_seconds: float = 60.0,
        learn_seconds: float = 1800.0,
        min_samples: int = 30,
        min_packets: int = 5,
        contamination: float = 0.01,
    ) -> None:
        self.model_path = model_path
        self.window_seconds = window_seconds
        self.learn_seconds = learn_seconds
        self.min_samples = min_samples
        self.min_packets = min_packets
        self.contamination = contamination

        self.model = None
        self.mean: list[float] = []
        self.std: list[float] = []
        self.samples: list[list[float]] = []
        self._learn_started: float | None = None
        self._window_start: float | None = None
        self._stats: dict[str, WindowStats] = {}

        if model_path and os.path.exists(model_path):
            self.load(model_path)

    @property
    def learning(self) -> bool:
        return self.model is None

    # --- flux de paquets ----------------------------------------------------------

    def process_packet(self, pkt: PacketInfo) -> list[Alert]:
        alerts: list[Alert] = []
        if self._window_start is None:
            self._window_start = pkt.timestamp
        elif pkt.timestamp - self._window_start >= self.window_seconds:
            alerts = self.close_window(end=pkt.timestamp)
            self._window_start = pkt.timestamp

        stats = self._stats.get(pkt.src_ip)
        if stats is None:
            if len(self._stats) >= MAX_TRACKED_PER_WINDOW:
                return alerts  # protection mémoire en cas d'inondation d'IP usurpées
            stats = self._stats[pkt.src_ip] = WindowStats()
        stats.add(pkt)
        return alerts

    def close_window(self, end: float) -> list[Alert]:
        """Termine la fenêtre en cours : apprentissage ou détection."""
        windows = {ip: s.vector() for ip, s in self._stats.items() if s.packets >= self.min_packets}
        self._stats = {}

        if self.learning:
            if self._learn_started is None:
                self._learn_started = end
            if len(self.samples) < MAX_TRAINING_SAMPLES:
                self.samples.extend(windows.values())
            if end - self._learn_started >= self.learn_seconds and len(self.samples) >= self.min_samples:
                self.fit()
                if self.model_path:
                    self.save(self.model_path)
            return []

        if not windows:
            return []
        # Un seul appel au modèle pour toutes les IP : bien plus rapide qu'IP par IP.
        ips = list(windows)
        scores = self.scores([windows[ip] for ip in ips])
        return [self._alert(ip, windows[ip], end, score) for ip, score in zip(ips, scores) if score < 0]

    # --- modèle ---------------------------------------------------------------

    def fit(self, samples: list[list[float]] | None = None) -> None:
        import numpy as np
        from sklearn.ensemble import IsolationForest

        data = np.array([transform(v) for v in (samples if samples is not None else self.samples)])
        if len(data) < self.min_samples:
            raise ValueError(f"pas assez de trafic pour apprendre ({len(data)} < {self.min_samples} fenêtres)")
        self.model = IsolationForest(n_estimators=200, contamination=self.contamination, random_state=42)
        self.model.fit(data)
        self.mean = data.mean(axis=0).tolist()
        self.std = [max(s, 1e-3) for s in data.std(axis=0).tolist()]
        self.samples = []
        log.warning("Modèle d'anomalies entraîné sur %d fenêtres de trafic", len(data))

    def scores(self, vectors: list[list[float]]) -> list[float]:
        """< 0 : anormal (plus c'est bas, plus c'est étrange)."""
        return [float(x) for x in self.model.decision_function([transform(v) for v in vectors])]

    def score(self, vector: list[float]) -> float:
        return self.scores([vector])[0]

    def is_anomaly(self, vector: list[float]) -> bool:
        return self.model is not None and self.score(vector) < 0

    def explain(self, vector: list[float]) -> list[str]:
        """Les 2 caractéristiques les plus éloignées de la normale, en clair."""
        values = transform(vector)
        gaps = [((v - m) / s, label) for v, m, s, (_, label) in zip(values, self.mean, self.std, FEATURES)]
        top = sorted(gaps, key=lambda g: abs(g[0]), reverse=True)[:2]
        return [f"{label} {'bien plus élevé' if z > 0 else 'bien plus bas'} que d'habitude" for z, label in top]

    def _alert(self, ip: str, vector: list[float], end: float, score: float) -> Alert:
        reasons = self.explain(vector)
        return Alert(
            timestamp=end,
            attack_type=self.attack_type,
            src_ip=ip,
            severity=Severity.MEDIUM,
            description="Comportement anormal (IA) : " + " ; ".join(reasons),
            details={
                "anomaly_score": round(score, 3),
                "window_seconds": self.window_seconds,
                **{name: round(v, 3) for (name, _), v in zip(FEATURES, vector)},
            },
        )

    def save(self, path: str) -> None:
        import joblib

        tmp = f"{path}.tmp"
        joblib.dump({"version": MODEL_VERSION, "model": self.model, "mean": self.mean, "std": self.std}, tmp)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)

    def load(self, path: str) -> None:
        # joblib utilise pickle : ne charger qu'un modèle créé par PilotSec sur cette machine.
        import joblib

        data = joblib.load(path)
        if data.get("version") != MODEL_VERSION:
            raise ValueError("modèle d'anomalies incompatible : refaire l'apprentissage")
        self.model, self.mean, self.std = data["model"], data["mean"], data["std"]
