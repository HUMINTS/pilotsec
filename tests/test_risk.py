import pytest

from pilotsec.blocker import Blocker, MemoryBackend
from pilotsec.models import Alert, Severity
from pilotsec.risk import RiskResponder, compute_scores, decay, level_for, level_name, points_for
from pilotsec.storage import Store

IP = "192.168.56.10"


class Clock:
    def __init__(self, t=100_000.0):
        self.t = t

    def __call__(self):
        return self.t


def test_points():
    assert points_for("scan_de_ports", Severity.MEDIUM) == 20
    assert points_for("connexion_apres_force_brute", "critique") == 100
    assert points_for("inconnue", "haute") == 40  # repli sur la gravité
    assert points_for("usurpation_arp", Severity.HIGH, blockable=False) == 0


def test_decay_half_life():
    assert decay(0) == 1
    assert decay(3600) == pytest.approx(0.5)
    assert decay(-50) == 1  # horloge décalée : jamais plus que la valeur de départ


@pytest.mark.parametrize("score, expected", [
    (0, None), (29.9, None), (30, (600, "blocage 10 min")), (59, (600, "blocage 10 min")),
    (60, (3600, "blocage 1 h")), (100, (None, "définitif")), (500, (None, "définitif")),
])
def test_levels(score, expected):
    assert level_for(score) == expected


def test_level_name():
    assert level_name(5) == "surveillance"


def test_compute_scores_with_decay():
    now = 10_000
    alerts = [
        {"ts": now, "attack_type": "scan_de_ports", "severity": "moyenne", "src_ip": "a"},
        {"ts": now - 3600, "attack_type": "force_brute", "severity": "haute", "src_ip": "a"},
        {"ts": now, "attack_type": "usurpation_arp", "severity": "haute", "src_ip": "b", "blockable": False},
    ]
    scores = compute_scores(alerts, now)
    assert scores["a"] == pytest.approx(20 + 40 * 0.5)
    assert "b" not in scores


@pytest.fixture
def env():
    store = Store(":memory:")
    backend = MemoryBackend()
    clock = Clock()
    blocker = Blocker(backend, store, clock=clock)
    blocker.start()
    responder = RiskResponder(blocker, store, clock=clock)

    def raise_alert(attack_type, severity, ip=IP, blockable=True):
        alert = Alert(clock.t, attack_type, ip, severity, attack_type, blockable=blockable)
        store.save_alert(alert)  # même ordre que dans le programme : base, puis réponse
        responder(alert)

    yield raise_alert, store, backend, clock
    store.close()


def test_single_scan_only_watched(env):
    raise_alert, store, backend, _ = env
    raise_alert("scan_de_ports", Severity.MEDIUM)
    assert backend.blocked == set()


def test_progressive_response(env):
    raise_alert, store, backend, clock = env
    raise_alert("scan_de_ports", Severity.MEDIUM)            # 20 → surveillance
    clock.t += 60
    raise_alert("scan_de_ports", Severity.MEDIUM)            # ~40 → 10 min
    block = store.get_active_block(IP)
    assert block["expires_at"] == pytest.approx(clock.t + 600)
    assert "blocage 10 min" in block["reason"]

    clock.t += 60
    raise_alert("injection_sql", Severity.HIGH)              # ~79 → 1 h
    assert store.get_active_block(IP)["expires_at"] == pytest.approx(clock.t + 3600)

    clock.t += 60
    raise_alert("force_brute", Severity.HIGH)                # ~117 → définitif
    assert store.get_active_block(IP)["expires_at"] is None
    assert backend.blocked == {IP}


def test_critical_alert_blocks_permanently_at_once(env):
    raise_alert, store, _, _ = env
    raise_alert("connexion_apres_force_brute", Severity.CRITICAL)
    assert store.get_active_block(IP)["expires_at"] is None


def test_score_cools_down(env):
    raise_alert, store, backend, clock = env
    raise_alert("scan_de_ports", Severity.MEDIUM)
    clock.t += 5 * 3600  # 5 heures plus tard, le premier scan ne vaut presque plus rien
    raise_alert("scan_de_ports", Severity.MEDIUM)
    assert backend.blocked == set()


def test_arp_alert_never_blocks(env):
    raise_alert, _, backend, _ = env
    raise_alert("usurpation_arp", Severity.HIGH, ip="192.168.56.1", blockable=False)
    raise_alert("usurpation_arp", Severity.HIGH, ip="192.168.56.1", blockable=False)
    assert backend.blocked == set()


def test_score_survives_restart(tmp_path):
    path = str(tmp_path / "r.db")
    clock = Clock()
    store = Store(path)
    store.save_alert(Alert(clock.t, "force_brute", IP, Severity.HIGH, "x"))
    store.close()

    store = Store(path)
    assert RiskResponder(Blocker(MemoryBackend(), store, clock=clock), store, clock=clock).score(IP) == 40
    store.close()
