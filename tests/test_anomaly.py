import random

import joblib
import pytest

from pilotsec.detectors.anomaly import AnomalyDetector, WindowStats
from pilotsec.models import PacketInfo

VICTIM = "192.168.56.20"


def normal_window(rng, ip, t0):
    """Trafic web ordinaire : quelques dizaines de paquets vers 1-2 ports."""
    packets = []
    for i in range(rng.randint(10, 60)):
        port = rng.choice([443, 443, 443, 80])
        flags = "S" if i == 0 else "PA"
        payload = b"GET / HTTP/1.1\r\n\r\n" if port == 80 and rng.random() < 0.3 else b""
        packets.append(PacketInfo(t0 + i * 0.5, ip, VICTIM, "TCP", 40000, port, flags, payload=payload))
    return packets


def normal_traffic(seed=0, windows=40, ips=8):
    rng = random.Random(seed)
    packets = []
    for w in range(windows):
        for k in range(ips):
            packets += normal_window(rng, f"10.0.0.{k + 1}", w * 60)
    return sorted(packets, key=lambda p: p.timestamp)


def vectors(packets):
    stats = {}
    for p in packets:
        stats.setdefault((int(p.timestamp // 60), p.src_ip), WindowStats()).add(p)
    return [s.vector() for s in stats.values() if s.packets >= 5]


@pytest.fixture
def trained():
    d = AnomalyDetector(None, min_samples=30)
    d.fit(vectors(normal_traffic()))
    return d


def stats_of(packets):
    s = WindowStats()
    for p in packets:
        s.add(p)
    return s.vector()


def test_window_features():
    v = stats_of([
        PacketInfo(0, "a", "b", "TCP", 1, 80, "S"),
        PacketInfo(0, "a", "c", "UDP", 1, 53),
        PacketInfo(0, "a", "b", "ICMP", icmp_type=8),
        PacketInfo(0, "a", "b", "TCP", 1, 80, "PA", payload=b"GET / HTTP/1.1"),
    ])
    assert v == [4, 2, 2, 0.25, 0.25, 0.25, 1]


def test_normal_traffic_not_flagged(trained):
    fresh = vectors(normal_traffic(seed=99, windows=10))
    flagged = sum(trained.is_anomaly(v) for v in fresh)
    assert flagged <= len(fresh) * 0.05  # au plus 5 % de fausses alertes


@pytest.mark.parametrize("name, packets", [
    ("exfiltration UDP vers beaucoup de destinations",
     [PacketInfo(i * 0.01, "10.0.0.66", f"203.0.113.{i % 200}", "UDP", 5000, 53) for i in range(3000)]),
    ("balayage lent du réseau (ping sweep)",
     [PacketInfo(i * 0.2, "10.0.0.66", f"192.168.56.{i % 254 + 1}", "ICMP", icmp_type=8) for i in range(250)]),
])
def test_unusual_traffic_flagged(trained, name, packets):
    vector = stats_of(packets)
    assert trained.is_anomaly(vector), name
    reasons = trained.explain(vector)
    assert len(reasons) == 2 and all("que d'habitude" in r for r in reasons)


def test_learning_then_detection_through_packets(tmp_path):
    model = tmp_path / "model.joblib"
    d = AnomalyDetector(str(model), window_seconds=60, learn_seconds=30 * 60, min_samples=30)
    assert d.learning
    for p in normal_traffic(windows=35):
        assert d.process_packet(p) == []          # aucune alerte pendant l'apprentissage
    assert not d.learning and model.exists()      # entraîné et enregistré automatiquement

    t = 36 * 60
    attack = [PacketInfo(t + i * 0.01, "10.0.0.66", f"203.0.113.{i % 200}", "UDP", 5000, 53) for i in range(3000)]
    alerts = []
    for p in attack + [PacketInfo(t + 120, "10.0.0.1", VICTIM, "TCP", 1, 443, "PA")]:  # ferme la fenêtre
        alerts += d.process_packet(p)
    assert [a.src_ip for a in alerts] == ["10.0.0.66"]
    assert alerts[0].attack_type == "comportement_anormal"
    assert alerts[0].description.startswith("Comportement anormal (IA)")
    assert alerts[0].details["anomaly_score"] < 0


def test_model_reloaded_on_restart(tmp_path, trained):
    path = str(tmp_path / "m.joblib")
    trained.save(path)
    again = AnomalyDetector(path)
    assert not again.learning
    v = stats_of([PacketInfo(i * 0.01, "x", f"203.0.113.{i % 200}", "UDP", 1, 53) for i in range(3000)])
    assert again.is_anomaly(v) == trained.is_anomaly(v)


def test_incompatible_model_refused(tmp_path):
    path = tmp_path / "old.joblib"
    joblib.dump({"version": 0}, path)
    with pytest.raises(ValueError, match="incompatible"):
        AnomalyDetector(str(path))


def test_not_enough_traffic():
    with pytest.raises(ValueError, match="pas assez"):
        AnomalyDetector(None, min_samples=30).fit([[10, 1, 1, 0, 0, 0, 0]] * 5)


def test_quiet_ips_ignored(trained):
    trained.process_packet(PacketInfo(0, "10.0.0.9", VICTIM, "TCP", 1, 443, "PA"))
    assert trained.close_window(end=60) == []  # 1 paquet < min_packets
