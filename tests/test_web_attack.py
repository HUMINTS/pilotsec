import pytest

from conftest import ATTACKER, VICTIM
from pilotsec.detectors.web_attack import WebAttackDetector
from pilotsec.models import PacketInfo, Severity


def http(request_line: str, body: str = "", port: int = 80) -> PacketInfo:
    raw = f"{request_line}\r\nHost: victime\r\nUser-Agent: test\r\n\r\n{body}".encode("latin-1")
    return PacketInfo(0.0, ATTACKER, VICTIM, "TCP", 50000, port, "PA", payload=raw)


@pytest.mark.parametrize("request_line", [
    "GET /login.php?user=admin'%20OR%20'1'='1 HTTP/1.1",
    "GET /item?id=1+OR+1=1 HTTP/1.1",
    "GET /item?id=1%20UNION%20SELECT%20username,password%20FROM%20users HTTP/1.1",
    "GET /item?id=1/**/UNION/**/ALL/**/SELECT/**/1,2 HTTP/1.1",
    "GET /item?id=1'-- HTTP/1.1",
    "GET /item?id=1;DROP%20TABLE%20users HTTP/1.1",
    "GET /item?id=1%20AND%20SLEEP(5) HTTP/1.1",
    "GET /item?id=1'%20AND%20(SELECT%20table_name%20FROM%20information_schema.tables) HTTP/1.1",
    "GET /item?id=1%2527%2520OR%25201%253D1 HTTP/1.1",  # double encodage
])
def test_sql_injection_detected(request_line):
    alert = WebAttackDetector().process_packet(http(request_line))
    assert alert is not None
    assert alert.attack_type == "injection_sql"
    assert alert.severity == Severity.HIGH
    assert alert.details["request"].startswith("GET /")


def test_sql_injection_in_post_body():
    alert = WebAttackDetector().process_packet(
        http("POST /login HTTP/1.1", body="username=admin'--&password=x"))
    assert alert is not None and alert.attack_type == "injection_sql"


@pytest.mark.parametrize("request_line", [
    "GET /search?q=<script>alert(1)</script> HTTP/1.1",
    "GET /search?q=%3Cscript%3Ealert(document.cookie)%3C%2Fscript%3E HTTP/1.1",
    "GET /search?q=<img%20src=x%20onerror=alert(1)> HTTP/1.1",
    "GET /search?q=<svg/onload=alert(1)> HTTP/1.1",
    "GET /go?url=javascript:alert(1) HTTP/1.1",
    "GET /p?x=<iframe%20src=//evil> HTTP/1.1",
])
def test_xss_detected(request_line):
    alert = WebAttackDetector().process_packet(http(request_line))
    assert alert is not None
    assert alert.attack_type == "xss"


@pytest.mark.parametrize("request_line, body", [
    ("GET / HTTP/1.1", ""),
    ("GET /recherche?q=l'ordre+du+jour HTTP/1.1", ""),
    ("GET /recherche?q=c'est+l'or+ou+l'argent HTTP/1.1", ""),
    ("GET /produits?couleur=rouge&tri=prix HTTP/1.1", ""),
    ("GET /docs/union-europeenne/select.html HTTP/1.1", ""),
    ("POST /commentaire HTTP/1.1", "texte=J'aime+bien+ce+site+;+merci"),
    ("GET /a?x=1<2 HTTP/1.1", ""),
])
def test_normal_requests_not_flagged(request_line, body):
    assert WebAttackDetector().process_packet(http(request_line, body)) is None


def test_non_http_payload_ignored():
    pkt = PacketInfo(0.0, ATTACKER, VICTIM, "TCP", 50000, 22, "PA",
                     payload=b"SSH-2.0-OpenSSH ' OR 1=1 <script>")
    assert WebAttackDetector().process_packet(pkt) is None


def test_packet_without_payload_ignored():
    assert WebAttackDetector().process_packet(PacketInfo(0.0, ATTACKER, VICTIM, "TCP", 1, 80, "S")) is None


def test_long_request_truncated_in_details():
    alert = WebAttackDetector().process_packet(http("GET /?q=<script>" + "A" * 5000 + " HTTP/1.1"))
    assert len(alert.details["request"]) == 300
