"""Tests de bout en bout : vrais paquets Scapy, fichier pcap et ligne de commande."""
import json

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import ICMPv6EchoRequest, IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.utils import wrpcap

from pilotsec.__main__ import main
from pilotsec.capture import packet_to_info, read_pcap

ATTACKER, VICTIM = "192.168.56.10", "192.168.56.20"


def test_tcp_syn_conversion():
    pkt = Ether() / IP(src=ATTACKER, dst=VICTIM) / TCP(sport=40000, dport=443, flags="S")
    pkt.time = 1000.5
    info = packet_to_info(pkt)
    assert (info.src_ip, info.dst_ip, info.protocol) == (ATTACKER, VICTIM, "TCP")
    assert (info.src_port, info.dst_port, info.tcp_flags) == (40000, 443, "S")
    assert info.timestamp == 1000.5
    assert info.is_tcp_probe


def test_udp_icmp_ipv6_and_non_ip():
    assert packet_to_info(IP(src=ATTACKER, dst=VICTIM) / UDP(dport=53)).protocol == "UDP"
    assert packet_to_info(IP(src=ATTACKER, dst=VICTIM) / ICMP()).protocol == "ICMP"
    v6 = packet_to_info(IPv6(src="2001:db8::1", dst="2001:db8::2") / TCP(dport=22, flags="S"))
    assert v6.src_ip == "2001:db8::1" and v6.protocol == "TCP"
    assert packet_to_info(IPv6(src="2001:db8::1", dst="2001:db8::2") / ICMPv6EchoRequest()).protocol == "ICMP"
    assert packet_to_info(Ether(type=0x88CC) / b"lldp") is None


def test_arp_and_payload_and_icmp_type():
    arp = packet_to_info(Ether() / ARP(op=2, psrc="192.168.56.1", hwsrc="AA:BB:CC:DD:EE:FF"))
    assert (arp.ip, arp.mac, arp.is_reply) == ("192.168.56.1", "aa:bb:cc:dd:ee:ff", True)

    http = packet_to_info(IP(src=ATTACKER, dst=VICTIM) / TCP(dport=80, flags="PA") / b"GET /?id=1 HTTP/1.1\r\n\r\n")
    assert http.payload.startswith(b"GET /?id=1")

    assert packet_to_info(IP(src=ATTACKER, dst=VICTIM) / ICMP(type=8)).is_ping
    assert not packet_to_info(IP(src=ATTACKER, dst=VICTIM) / ICMP(type=0)).is_ping
    assert packet_to_info(IPv6(src="2001:db8::1", dst="2001:db8::2") / ICMPv6EchoRequest()).is_ping


def nmap_like_pcap(path):
    """Simule `nmap -sS` : SYN vers 100 ports, puis un peu de trafic normal."""
    packets = []
    for i, port in enumerate(range(1, 101)):
        p = Ether() / IP(src=ATTACKER, dst=VICTIM) / TCP(sport=50000, dport=port, flags="S")
        p.time = 1_000_000 + i * 0.005
        packets.append(p)
    for i in range(50):
        p = Ether() / IP(src="192.168.56.30", dst=VICTIM) / TCP(sport=51000, dport=443, flags="PA")
        p.time = 1_000_001 + i * 0.01
        packets.append(p)
    wrpcap(str(path), packets)


def test_read_pcap(tmp_path):
    pcap = tmp_path / "scan.pcap"
    nmap_like_pcap(pcap)
    assert len(list(read_pcap(str(pcap)))) == 150


def test_cli_detects_scan_in_pcap(tmp_path, capsys):
    pcap, alerts_file = tmp_path / "scan.pcap", tmp_path / "alerts.jsonl"
    nmap_like_pcap(pcap)

    assert main(["--pcap", str(pcap), "--alerts-file", str(alerts_file), "--db", ""]) == 0

    lines = alerts_file.read_text(encoding="utf-8").splitlines()
    # 100 ports = 5 séries de 20, mais l'anti-spam n'en garde qu'une
    assert len(lines) == 1
    alert = json.loads(lines[0])
    assert alert["attack_type"] == "scan_de_ports"
    assert alert["src_ip"] == ATTACKER
    assert "Scan de ports" in capsys.readouterr().out


def test_cli_detects_brute_force_then_compromise(tmp_path):
    log, alerts_file = tmp_path / "auth.log", tmp_path / "alerts.jsonl"
    lines = [
        f"Dec 15 10:00:{s:02d} srv sshd[1]: Failed password for root from {ATTACKER} port 4242 ssh2"
        for s in range(6)
    ]
    lines.append(f"Dec 15 10:00:30 srv sshd[1]: Accepted password for root from {ATTACKER} port 4242 ssh2")
    lines.append("Dec 15 10:00:31 srv sshd[1]: Accepted password for alice from 192.168.56.30 port 1 ssh2")
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")

    assert main(["--replay-auth-log", str(log), "--alerts-file", str(alerts_file), "--db", ""]) == 0

    alerts = [json.loads(l) for l in alerts_file.read_text(encoding="utf-8").splitlines()]
    assert [(a["attack_type"], a["severity"]) for a in alerts] == [
        ("force_brute", "haute"),
        ("connexion_apres_force_brute", "critique"),
    ]


def test_cli_live_without_root_gives_clear_error(capsys, monkeypatch, tmp_path):
    monkeypatch.setattr("os.geteuid", lambda: 1000)
    assert main(["--no-auth-log", "--alerts-file", "", "--db", str(tmp_path / "x.db")]) == 2
    assert "root" in capsys.readouterr().err


def test_cli_in_fresh_process_decodes_ethernet(tmp_path):
    """Bogue trouvé en démo : sans import des couches Scapy, le pcap était lu en « Raw »."""
    import subprocess
    import sys
    from pathlib import Path

    pcap, alerts_file = tmp_path / "scan.pcap", tmp_path / "alerts.jsonl"
    nmap_like_pcap(pcap)
    root = Path(__file__).resolve().parent.parent
    result = subprocess.run(
        [sys.executable, "-m", "pilotsec", "--pcap", str(pcap), "--alerts-file", str(alerts_file), "--db", ""],
        cwd=root, capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 0, result.stderr
    assert "Scan de ports" in result.stdout
    assert "Raw packets" not in result.stderr


def test_cli_offline_saves_alerts_in_database(tmp_path):
    from pilotsec.storage import Store

    pcap, db = tmp_path / "scan.pcap", tmp_path / "pilotsec.db"
    nmap_like_pcap(pcap)
    assert main(["--pcap", str(pcap), "--alerts-file", "", "--db", str(db), "--mode", "ips"]) == 0

    store = Store(str(db))
    alerts = store.list_alerts()
    assert [a["attack_type"] for a in alerts] == ["scan_de_ports"]
    assert store.active_blocks() == []  # analyse de fichier : jamais de blocage
    store.close()


def test_cli_rejects_invalid_whitelist(capsys):
    assert main(["--pcap", "x.pcap", "--whitelist", "pas-une-ip", "--db", ""]) == 2
    assert "liste blanche" in capsys.readouterr().err


def test_cli_ips_mode_requires_root(capsys, monkeypatch, tmp_path):
    monkeypatch.setattr("os.geteuid", lambda: 1000)
    assert main(["--no-network", "--mode", "ips", "--db", str(tmp_path / "x.db"), "--alerts-file", ""]) == 2
    assert "root" in capsys.readouterr().err


def all_attacks_pcap(path):
    """Un pcap avec chaque type d'attaque, comme pendant la démonstration."""
    t0 = 1_000_000.0
    pk = []

    def add(p, t):
        p.time = t
        pk.append(p)

    # Passerelle légitime, puis Kali qui annonce sa propre IP et usurpe la passerelle
    add(Ether() / ARP(op=2, psrc="192.168.56.1", hwsrc="aa:aa:aa:aa:aa:01"), t0)
    add(Ether() / ARP(op=2, psrc=ATTACKER, hwsrc="ee:ee:ee:ee:ee:66"), t0 + 0.1)
    add(Ether() / ARP(op=2, psrc="192.168.56.1", hwsrc="ee:ee:ee:ee:ee:66"), t0 + 0.2)
    for i in range(250):  # SYN flood depuis .40
        add(Ether() / IP(src="192.168.56.40", dst=VICTIM) / TCP(dport=80, flags="S"), t0 + 1 + i / 1000)
    for i in range(120):  # ping flood depuis .41
        add(Ether() / IP(src="192.168.56.41", dst=VICTIM) / ICMP(type=8), t0 + 2 + i / 1000)
    add(Ether() / IP(src="192.168.56.42", dst=VICTIM) / TCP(dport=80, flags="PA")
        / b"GET /item?id=1%20UNION%20SELECT%20password%20FROM%20users HTTP/1.1\r\nHost: v\r\n\r\n", t0 + 3)
    add(Ether() / IP(src="192.168.56.43", dst=VICTIM) / TCP(dport=80, flags="PA")
        / b"GET /s?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1\r\nHost: v\r\n\r\n", t0 + 4)
    add(Ether() / IP(src="50.16.16.211", dst=VICTIM) / TCP(dport=22, flags="S"), t0 + 5)
    add(Ether() / IP(src=VICTIM, dst="162.243.103.246") / TCP(dport=443, flags="S"), t0 + 6)
    wrpcap(str(path), pk)


def test_cli_detects_every_attack_type(tmp_path):
    from pilotsec.storage import Store

    pcap, db, bl = tmp_path / "all.pcap", tmp_path / "p.db", tmp_path / "bl.txt"
    all_attacks_pcap(pcap)
    bl.write_text("# liste noire\n50.16.16.211\n162.243.103.246\n", encoding="utf-8")
    assert main(["--pcap", str(pcap), "--blacklist", str(bl), "--db", str(db), "--alerts-file", ""]) == 0

    store = Store(str(db))
    found = {(a["attack_type"], a["src_ip"]) for a in store.list_alerts()}
    store.close()
    assert found == {
        ("usurpation_arp", "192.168.56.1"),
        ("syn_flood", "192.168.56.40"),
        ("ping_flood", "192.168.56.41"),
        ("injection_sql", "192.168.56.42"),
        ("xss", "192.168.56.43"),
        ("ip_malveillante", "50.16.16.211"),
        ("connexion_vers_ip_malveillante", "162.243.103.246"),
    }


def test_cli_report(tmp_path):
    from pilotsec.storage import Store

    db, pdf = tmp_path / "p.db", tmp_path / "r.pdf"
    Store(str(db)).close()
    assert main(["--db", str(db), "--report", str(pdf), "--report-days", "1"]) == 0
    assert pdf.read_bytes().startswith(b"%PDF")


def test_cli_anomaly_training(tmp_path, capsys):
    """Entraîne sur un pcap de trafic normal, puis le modèle est chargé au lancement suivant."""
    import random

    rng = random.Random(0)
    packets = []
    for w in range(35):
        for k in range(6):
            for i in range(rng.randint(6, 12)):
                p = Ether() / IP(src=f"10.0.0.{k + 1}", dst=VICTIM) / TCP(dport=443, flags="PA")
                p.time = w * 60 + i * 0.5 + k * 0.01
                packets.append(p)
    packets.sort(key=lambda p: p.time)
    pcap, model = tmp_path / "normal.pcap", tmp_path / "m.joblib"
    wrpcap(str(pcap), packets)

    assert main(["--anomaly-train", str(pcap), "--anomaly-model", str(model)]) == 0
    assert model.exists()
    short = tmp_path / "court.pcap"
    wrpcap(str(short), packets[:20])  # bien trop court pour apprendre
    assert main(["--anomaly-train", str(short), "--anomaly-model", str(tmp_path / "x.joblib")]) == 1

    capsys.readouterr()
    assert main(["--pcap", str(pcap), "--anomaly", "--anomaly-model", str(model),
                 "--db", "", "--alerts-file", ""]) == 0
    assert "modèle chargé" in capsys.readouterr().out
