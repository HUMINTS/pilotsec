from conftest import fail, syn
from pilotsec.detectors import BruteForceDetector, PortScanDetector
from pilotsec.engine import DetectionEngine


def make_engine(**kwargs):
    return DetectionEngine(
        packet_detectors=[PortScanDetector(port_threshold=20)],
        auth_detectors=[BruteForceDetector(failure_threshold=5)],
        **kwargs,
    )


def scan(engine, t=0.0, src="10.0.0.1"):
    for port in range(1, 21):
        engine.handle_packet(syn(port, t=t, src=src))


def test_alerts_go_to_handlers():
    engine = make_engine()
    received = []
    engine.on_alert(received.append)
    scan(engine)
    for i in range(5):
        engine.handle_auth(fail(t=i))
    assert [a.attack_type for a in received] == ["scan_de_ports", "force_brute"]
    assert list(engine.alerts) == received
    assert engine.alert_count == 2


def test_same_attack_same_ip_is_deduplicated_during_cooldown():
    engine = make_engine(cooldown_seconds=60)
    scan(engine, t=0)
    scan(engine, t=30)
    scan(engine, t=100)  # après le délai : nouvelle alerte
    assert len(engine.alerts) == 2
    assert engine.suppressed == 1


def test_different_ips_are_not_deduplicated():
    engine = make_engine()
    scan(engine, src="10.0.0.1")
    scan(engine, src="10.0.0.2")
    assert len(engine.alerts) == 2


def test_whitelisted_ip_never_alerts():
    engine = make_engine(whitelist={"10.0.0.1"})
    scan(engine, src="10.0.0.1")
    for i in range(10):
        engine.handle_auth(fail(t=i, src="10.0.0.1"))
    assert len(engine.alerts) == 0


def test_localhost_whitelisted_by_default():
    engine = make_engine()
    scan(engine, src="127.0.0.1")
    assert len(engine.alerts) == 0


def test_broken_handler_does_not_stop_detection():
    engine = make_engine()
    received = []

    def broken(alert):
        raise RuntimeError("panne")

    engine.on_alert(broken)
    engine.on_alert(received.append)
    scan(engine)
    assert len(received) == 1
