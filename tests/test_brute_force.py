import pytest

from conftest import ATTACKER, fail, ok
from pilotsec.detectors.brute_force import BruteForceDetector
from pilotsec.models import Severity


def feed(detector, events):
    return [a for e in events if (a := detector.process_auth(e))]


def test_few_failures_no_alert():
    d = BruteForceDetector(failure_threshold=5, window_seconds=60)
    assert feed(d, [fail(t=i) for i in range(4)]) == []


def test_brute_force_detected():
    d = BruteForceDetector(failure_threshold=5, window_seconds=60)
    alerts = feed(d, [fail(t=i, user=u) for i, u in enumerate(["root", "admin", "root", "pi", "test"])])

    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.attack_type == "force_brute"
    assert alert.severity == Severity.HIGH
    assert alert.src_ip == ATTACKER
    assert alert.details["failures"] == 5
    assert alert.details["usernames"] == ["admin", "pi", "root", "test"]


def test_failures_spread_over_time_are_not_brute_force():
    d = BruteForceDetector(failure_threshold=5, window_seconds=60)
    # Un utilisateur qui se trompe une fois toutes les 30 s
    assert feed(d, [fail(t=i * 30) for i in range(20)]) == []


def test_each_ip_counted_separately():
    d = BruteForceDetector(failure_threshold=5)
    events = [fail(t=i, src=f"10.0.0.{i}") for i in range(20)]
    assert feed(d, events) == []


def test_success_after_brute_force_is_critical():
    d = BruteForceDetector(failure_threshold=5, compromise_memory_seconds=600)
    feed(d, [fail(t=i) for i in range(5)])

    alert = d.process_auth(ok(t=30, user="root"))
    assert alert is not None
    assert alert.attack_type == "connexion_apres_force_brute"
    assert alert.severity == Severity.CRITICAL
    assert alert.details["username"] == "root"


def test_normal_login_no_alert():
    d = BruteForceDetector()
    assert d.process_auth(ok()) is None


def test_typo_then_success_no_alert():
    d = BruteForceDetector(failure_threshold=5)
    assert feed(d, [fail(t=0), fail(t=5), ok(t=10)]) == []


def test_success_long_after_attack_no_alert():
    d = BruteForceDetector(failure_threshold=5, compromise_memory_seconds=600)
    feed(d, [fail(t=i) for i in range(5)])
    assert d.process_auth(ok(t=5000)) is None


def test_success_resets_failure_counter():
    d = BruteForceDetector(failure_threshold=5)
    feed(d, [fail(t=0), fail(t=1), fail(t=2), fail(t=3), ok(t=4)])
    assert d.process_auth(fail(t=5)) is None


def test_invalid_threshold():
    with pytest.raises(ValueError):
        BruteForceDetector(failure_threshold=0)
