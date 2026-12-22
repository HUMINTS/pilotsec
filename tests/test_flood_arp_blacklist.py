import io
import urllib.request

import pytest

from conftest import ATTACKER, VICTIM, syn
from pilotsec.detectors.arp_spoof import ArpSpoofDetector
from pilotsec.detectors.blacklist import BlacklistDetector, download_blacklist, parse_blacklist
from pilotsec.detectors.flood import RateCounter, FloodDetector
from pilotsec.models import ArpInfo, PacketInfo, Severity


# --- flood ---------------------------------------------------------------------

def ping(t, src=ATTACKER, icmp_type=8):
    return PacketInfo(t, src, VICTIM, "ICMP", icmp_type=icmp_type)


def feed(detector, packets):
    return [a for p in packets if (a := detector.process_packet(p))]


def test_rate_counter():
    rc = RateCounter(threshold=3, window=1.0)
    assert not rc.hit("a", 0.0)
    assert not rc.hit("a", 0.5)
    assert rc.hit("a", 0.9)
    assert not rc.hit("a", 1.0)  # remis à zéro après détection
    # 3 événements étalés sur plus d'une seconde : pas de seuil
    rc2 = RateCounter(threshold=3, window=1.0)
    assert not any(rc2.hit("b", t) for t in (0.0, 0.6, 1.2, 1.8, 2.4))


def test_syn_flood_detected():
    d = FloodDetector(syn_per_second=200)
    alerts = feed(d, [syn(80, t=i / 1000) for i in range(200)])  # 200 SYN en 0,2 s
    assert len(alerts) == 1
    assert alerts[0].attack_type == "syn_flood"
    assert alerts[0].severity == Severity.HIGH


def test_fast_port_scan_is_not_a_syn_flood():
    d = FloodDetector(syn_per_second=200)
    assert feed(d, [syn(port, t=port / 10_000) for port in range(1, 1001)]) == []  # nmap -T5 : 1000 ports en 0,1 s


def test_normal_connection_rate_not_a_flood():
    d = FloodDetector(syn_per_second=200)
    assert feed(d, [syn(443, t=i * 0.05) for i in range(1000)]) == []  # 20 connexions/s


def test_ping_flood_detected_but_not_normal_ping():
    d = FloodDetector(ping_per_second=100)
    assert feed(d, [ping(float(i)) for i in range(10)]) == []  # ping classique : 1/s
    alerts = feed(d, [ping(100 + i / 1000) for i in range(100)])
    assert [a.attack_type for a in alerts] == ["ping_flood"]


def test_ping_replies_ignored():
    d = FloodDetector(ping_per_second=10)
    assert feed(d, [ping(i / 1000, icmp_type=0) for i in range(100)]) == []


def test_synack_not_counted_as_syn():
    d = FloodDetector(syn_per_second=10)
    assert feed(d, [syn(80, t=i / 1000, flags="SA") for i in range(100)]) == []


# --- usurpation ARP ------------------------------------------------------------

GATEWAY, GW_MAC, EVIL_MAC = "192.168.56.1", "aa:aa:aa:aa:aa:01", "ee:ee:ee:ee:ee:66"


def test_arp_spoof_detected():
    d = ArpSpoofDetector()
    assert d.process_arp(ArpInfo(0, GATEWAY, GW_MAC, True)) is None
    assert d.process_arp(ArpInfo(1, ATTACKER, EVIL_MAC, False)) is None  # l'attaquant annonce sa vraie IP
    alert = d.process_arp(ArpInfo(2, GATEWAY, EVIL_MAC, True))

    assert alert is not None
    assert alert.attack_type == "usurpation_arp"
    assert alert.src_ip == GATEWAY
    assert alert.blockable is False  # ne surtout pas bloquer la passerelle !
    assert alert.details["attacker_mac"] == EVIL_MAC
    assert alert.details["legit_mac"] == GW_MAC
    assert alert.details["attacker_ips"] == [ATTACKER]


def test_same_mac_repeated_is_fine():
    d = ArpSpoofDetector()
    assert all(d.process_arp(ArpInfo(t, GATEWAY, GW_MAC, True)) is None for t in range(100))


def test_legit_mac_keeps_priority_after_spoof():
    d = ArpSpoofDetector()
    d.process_arp(ArpInfo(0, GATEWAY, GW_MAC, True))
    d.process_arp(ArpInfo(1, GATEWAY, EVIL_MAC, True))
    assert d.process_arp(ArpInfo(2, GATEWAY, GW_MAC, True)) is None
    assert d.process_arp(ArpInfo(3, GATEWAY, EVIL_MAC, True)) is not None


def test_mac_change_after_long_silence_is_accepted():
    d = ArpSpoofDetector(forget_after_seconds=600)
    d.process_arp(ArpInfo(0, GATEWAY, GW_MAC, True))
    assert d.process_arp(ArpInfo(1000, GATEWAY, "bb:bb:bb:bb:bb:02", True)) is None


def test_arp_probe_ignored():
    d = ArpSpoofDetector()
    d.process_arp(ArpInfo(0, "0.0.0.0", GW_MAC, False))
    assert d.process_arp(ArpInfo(1, "0.0.0.0", EVIL_MAC, False)) is None


# --- liste noire ---------------------------------------------------------------

FEODO_SAMPLE = """\
################################################################
# abuse.ch Feodo Tracker Botnet C2 IP Blocklist (recommended)  #
################################################################
#
# DstIP
50.16.16.211
162.243.103.246
pas-une-ip
203.0.113.0/24
198.51.100.7/32 ; commentaire
"""


def test_parse_blacklist():
    ips, networks = parse_blacklist(FEODO_SAMPLE)
    assert ips == {"50.16.16.211", "162.243.103.246", "198.51.100.7"}
    assert [str(n) for n in networks] == ["203.0.113.0/24"]


def test_blacklist_incoming_and_outgoing():
    d = BlacklistDetector(*parse_blacklist(FEODO_SAMPLE))
    incoming = d.process_packet(PacketInfo(0, "50.16.16.211", VICTIM, "TCP", 4444, 22, "S"))
    assert incoming.attack_type == "ip_malveillante" and incoming.src_ip == "50.16.16.211"

    outgoing = d.process_packet(PacketInfo(0, VICTIM, "203.0.113.50", "TCP", 50000, 443, "S"))
    assert outgoing.attack_type == "connexion_vers_ip_malveillante"
    assert outgoing.severity == Severity.CRITICAL
    assert outgoing.src_ip == "203.0.113.50"  # c'est l'IP malveillante qu'on bloquera
    assert outgoing.details["local_host"] == VICTIM

    assert d.process_packet(PacketInfo(0, ATTACKER, VICTIM, "TCP", 1, 80, "S")) is None


def test_blacklist_from_file(tmp_path):
    path = tmp_path / "bl.txt"
    path.write_text(FEODO_SAMPLE, encoding="utf-8")
    assert len(BlacklistDetector.from_file(str(path))) == 4


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_network_lookup_with_overlaps_and_ipv6():
    d = BlacklistDetector(*parse_blacklist(
        "10.0.0.0/8\n10.5.0.0/16\n192.168.0.0/24\n192.168.1.0/24\n2001:db8::/32\n"))
    assert d.contains("10.255.255.255") and d.contains("10.5.1.1")
    assert d.contains("192.168.0.0") and d.contains("192.168.1.255")  # deux réseaux voisins fusionnés
    assert not d.contains("192.168.2.0") and not d.contains("9.255.255.255") and not d.contains("11.0.0.0")
    assert d.contains("2001:db8:ffff::1") and not d.contains("2001:db9::1")


def test_lookup_matches_naive_check_on_random_ips():
    import ipaddress
    import random

    rng = random.Random(1)
    nets = [ipaddress.ip_network(f"{rng.randrange(1, 223)}.{rng.randrange(256)}.0.0/{rng.choice([12, 16, 20, 24])}",
                                 strict=False) for _ in range(300)]
    d = BlacklistDetector(set(), nets)
    for _ in range(5000):
        ip = ipaddress.ip_address(rng.getrandbits(32))
        assert d.contains(str(ip)) == any(ip in n for n in nets)


SPAMHAUS_SAMPLE = "; Spamhaus DROP List\n1.10.16.0/20 ; SBL256894\n2.56.192.0/22 ; SBL459831\n"


def fake_sources(monkeypatch, responses):
    def fake_urlopen(request, timeout):
        body = responses[request.full_url]
        if isinstance(body, Exception):
            raise body
        return FakeResponse(body.encode())
    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)


SOURCES = {"spamhaus-drop": "https://drop.test/drop.txt", "feodo": "https://feodo.test/ip.txt"}


def test_download_merges_sources(tmp_path, monkeypatch):
    fake_sources(monkeypatch, {SOURCES["spamhaus-drop"]: SPAMHAUS_SAMPLE, SOURCES["feodo"]: FEODO_SAMPLE})
    path = tmp_path / "bl.txt"
    assert download_blacklist(str(path), sources=SOURCES) == {"spamhaus-drop": 2, "feodo": 4}
    d = BlacklistDetector.from_file(str(path))
    assert d.contains("1.10.20.1") and d.contains("50.16.16.211")


def test_download_survives_one_source_down(tmp_path, monkeypatch):
    fake_sources(monkeypatch, {SOURCES["spamhaus-drop"]: OSError("timeout"), SOURCES["feodo"]: FEODO_SAMPLE})
    assert download_blacklist(str(tmp_path / "bl.txt"), sources=SOURCES) == {"feodo": 4}


def test_download_all_sources_bad_keeps_old_file(tmp_path, monkeypatch):
    path = tmp_path / "bl.txt"
    path.write_text("1.2.3.4\n", encoding="utf-8")
    fake_sources(monkeypatch, {SOURCES["spamhaus-drop"]: "<html>erreur</html>", SOURCES["feodo"]: OSError("x")})
    with pytest.raises(ValueError):
        download_blacklist(str(path), sources=SOURCES)
    assert path.read_text(encoding="utf-8") == "1.2.3.4\n"
