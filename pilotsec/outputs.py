"""Sorties des alertes : console (en couleur) et fichier JSON Lines."""
from __future__ import annotations

import json
import sys
import threading
from datetime import datetime
from typing import TextIO

from pilotsec.models import Alert, Severity

_COLORS = {
    Severity.LOW: "\033[36m",
    Severity.MEDIUM: "\033[33m",
    Severity.HIGH: "\033[31m",
    Severity.CRITICAL: "\033[1;37;41m",
}
_RESET = "\033[0m"


def format_alert(alert: Alert, color: bool = False) -> str:
    when = datetime.fromtimestamp(alert.timestamp).strftime("%Y-%m-%d %H:%M:%S")
    level = f"[{alert.severity.value.upper()}]"
    if color:
        level = f"{_COLORS[alert.severity]}{level}{_RESET}"
    return f"{when} {level} {alert.src_ip} — {alert.description}"


class ConsoleOutput:
    def __init__(self, stream: TextIO | None = None) -> None:
        self.stream = stream or sys.stdout
        self.color = hasattr(self.stream, "isatty") and self.stream.isatty()

    def __call__(self, alert: Alert) -> None:
        print(format_alert(alert, color=self.color), file=self.stream, flush=True)


class JsonlOutput:
    """Une alerte par ligne JSON : simple à relire, et à importer en base en semaine 2."""

    def __init__(self, path: str) -> None:
        self.path = path
        self._lock = threading.Lock()

    def __call__(self, alert: Alert) -> None:
        line = json.dumps(alert.to_dict(), ensure_ascii=False)
        with self._lock, open(self.path, "a", encoding="utf-8") as f:
            f.write(line + "\n")
