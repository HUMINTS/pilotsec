import pytest

from conftest import ATTACKER, VICTIM, syn
from pilotsec.detectors.port_scan import MAX_PROBES_PER_IP, PortScanDetector
from pilotsec.models import PacketInfo, Severity


def feed(detector, packets):
    return [a for p in packets if (a := detector.process_packet(p))]


def test_below_threshold_no_alert():
    d = PortScanDetector(port_threshold=20, window_seconds=10)
    assert feed(d, [syn(port, t=port * 0.01) for port in range(1, 20)]) == []


def test_scan_reaching_threshold_raises_one_alert():
    d = PortScanDetector(port_threshold=20, window_seconds=10)
    alerts = feed(d, [syn(port, t=port * 0.01) for port in range(1, 21)])

    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.attack_type == "scan_de_ports"
    assert alert.src_ip == ATTACKER
    assert alert.severity == Severity.MEDIUM
    assert alert.details["ports_count"] == 20
    assert alert.details["target"] == VICTIM


def test_same_port_repeated_is_not_a_scan():
    d = PortScanDetector(port_threshold=20)
    assert feed(d, [syn(22, t=i * 0.01) for i in range(500)]) == []


def test_slow_scan_outside_window_is_not_detected():
    d = PortScanDetector(port_threshold=20, window_seconds=10)
    # 1 port toutes les 2 s : jamais plus de 6 ports dans la fenêtre de 10 s
    assert feed(d, [syn(port, t=port * 2.0) for port in range(1, 100)]) == []


def test_each_ip_is_counted_separately():
    d = PortScanDetector(port_threshold=20)
    packets = []
    for port in range(1, 15):
        packets.append(syn(port, t=port * 0.01, src="10.0.0.1"))
        packets.append(syn(port, t=port * 0.01, src="10.0.0.2"))
    assert feed(d, packets) == []


@pytest.mark.parametrize("flags", ["S", "F", "", "FPU"])  # SYN, FIN, NULL, XMAS
def test_stealth_scan_types_are_detected(flags):
    d = PortScanDetector(port_threshold=20)
    alerts = feed(d, [syn(port, t=0.0, flags=flags) for port in range(1, 21)])
    assert len(alerts) == 1


@pytest.mark.parametrize("flags", ["A", "PA", "SA", "R", "RA"])
def test_established_traffic_is_ignored(flags):
    d = PortScanDetector(port_threshold=20)
    assert feed(d, [syn(port, flags=flags) for port in range(1, 100)]) == []


def test_udp_scan_detected():
    d = PortScanDetector(port_threshold=20)
    packets = [PacketInfo(0.0, ATTACKER, VICTIM, "UDP", 5000, port) for port in range(1, 21)]
    assert len(feed(d, packets)) == 1


def test_icmp_ignored():
    d = PortScanDetector(port_threshold=2)
    assert d.process_packet(PacketInfo(0.0, ATTACKER, VICTIM, "ICMP")) is None


def test_state_is_reset_after_alert():
    d = PortScanDetector(port_threshold=20)
    feed(d, [syn(port) for port in range(1, 21)])
    assert d.tracked_ips() == 0
    # Une nouvelle série complète redéclenche une alerte (le moteur gère l'anti-spam)
    assert len(feed(d, [syn(port, t=1.0) for port in range(100, 120)])) == 1


def test_memory_per_ip_is_bounded():
    d = PortScanDetector(port_threshold=10**6, window_seconds=10**6)
    feed(d, [syn(22, t=i * 1e-6) for i in range(MAX_PROBES_PER_IP + 500)])
    assert len(d._probes[ATTACKER]) == MAX_PROBES_PER_IP


def test_invalid_threshold():
    with pytest.raises(ValueError):
        PortScanDetector(port_threshold=1)
