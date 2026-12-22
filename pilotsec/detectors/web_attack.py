"""Détection d'attaques web (injection SQL, XSS) dans les requêtes HTTP en clair.

Limites : le HTTPS est chiffré, donc invisible ; une requête coupée en plusieurs
paquets n'est analysée que paquet par paquet.
"""
from __future__ import annotations

import re
from urllib.parse import unquote_plus

from pilotsec.models import Alert, PacketInfo, Severity

HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"PATCH ", b"HEAD ", b"OPTIONS ")

# (nom lisible, motif) — testés sur le texte décodé et mis en minuscules
SQLI_PATTERNS = [
    # ' OR '1'='1  /  ' or 1=1  /  1 OR 1=1 — l'espace après OR évite « l'ordre=… »
    ("tautologie OR", re.compile(r"'\s*\)?\s*or\s+'?[\w']*'?\s*(?:=|like)|\bor\s+\d+\s*=\s*\d+")),
    ("UNION SELECT", re.compile(r"\bunion(?:\s|/\*.*?\*/|\+)+(?:all(?:\s|\+)+)?select\b")),
    ("commentaire SQL après guillemet", re.compile(r"'\s*(?:--|#|/\*)")),
    ("requête empilée", re.compile(r";\s*(?:drop|delete|insert|update|shutdown|exec)\b")),
    ("injection à l'aveugle (délai)", re.compile(r"\b(?:sleep|pg_sleep|benchmark)\s*\(|waitfor\s+delay")),
    ("lecture du schéma", re.compile(r"\binformation_schema\b|\bsqlite_master\b")),
]

XSS_PATTERNS = [
    ("balise script", re.compile(r"<\s*script\b")),
    ("gestionnaire d'événement", re.compile(r"<[^>]*\bon[a-z]+\s*=")),
    ("URL javascript:", re.compile(r"javascript\s*:")),
    ("iframe / object", re.compile(r"<\s*(?:iframe|object|embed)\b")),
    ("vol de cookie", re.compile(r"document\s*\.\s*cookie")),
]


def extract_http_request(payload: bytes) -> tuple[str, str] | None:
    """Renvoie (ligne de requête, corps) si `payload` est une requête HTTP, sinon None."""
    if not payload.startswith(HTTP_METHODS):
        return None
    text = payload.decode("latin-1")
    head, _, body = text.partition("\r\n\r\n")
    request_line = head.split("\r\n", 1)[0]
    return request_line, body


def normalize(text: str) -> str:
    """Décode deux fois (%2527 → %27 → ') : les attaquants encodent pour passer les filtres."""
    for _ in range(2):
        text = unquote_plus(text)
    return text.lower()


def find_match(text: str, patterns) -> str | None:
    for name, pattern in patterns:
        if pattern.search(text):
            return name
    return None


class WebAttackDetector:
    def process_packet(self, pkt: PacketInfo) -> Alert | None:
        if pkt.protocol != "TCP" or not pkt.payload:
            return None
        request = extract_http_request(pkt.payload)
        if request is None:
            return None
        request_line, body = request
        text = normalize(request_line + "\n" + body)

        for attack_type, label, patterns in (
            ("injection_sql", "Injection SQL", SQLI_PATTERNS),
            ("xss", "Attaque XSS", XSS_PATTERNS),
        ):
            technique = find_match(text, patterns)
            if technique:
                return Alert(
                    timestamp=pkt.timestamp,
                    attack_type=attack_type,
                    src_ip=pkt.src_ip,
                    severity=Severity.HIGH,
                    description=f"{label} ({technique}) vers le port {pkt.dst_port}",
                    details={
                        "technique": technique,
                        "request": request_line[:300],
                        "target": pkt.dst_ip,
                        "port": pkt.dst_port,
                    },
                )
        return None
