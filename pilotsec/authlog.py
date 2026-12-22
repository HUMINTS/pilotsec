"""Lecture du journal d'authentification Linux (/var/log/auth.log) pour SSH."""
from __future__ import annotations

import os
import re
from datetime import datetime

from pilotsec.models import AuthEvent

# Exemples de lignes reconnues :
#   Dec 15 10:00:01 srv sshd[123]: Failed password for root from 10.0.0.5 port 4242 ssh2
#   Dec 15 10:00:01 srv sshd[123]: Failed password for invalid user bob from 10.0.0.5 port 4242 ssh2
#   2026-12-15T10:00:01.123456+01:00 srv sshd[123]: Accepted password for alice from 10.0.0.5 port 4242 ssh2
_SYSLOG_TS = r"(?P<syslog>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})"
_ISO_TS = r"(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)"
_LINE_RE = re.compile(
    rf"^(?:{_SYSLOG_TS}|{_ISO_TS})\s+\S+\s+sshd(?:-session)?\[\d+\]:\s+"
    r"(?P<result>Failed|Accepted)\s+(?:password|publickey|keyboard-interactive/pam)\s+for\s+"
    r"(?:invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>[0-9A-Fa-f:.]+)\s+port\s+\d+"
)


def parse_auth_line(line: str, year: int | None = None) -> AuthEvent | None:
    """Transforme une ligne de auth.log en AuthEvent, ou None si elle ne concerne pas un login SSH."""
    match = _LINE_RE.match(line.strip())
    if not match:
        return None

    if match["iso"]:
        timestamp = datetime.fromisoformat(match["iso"].replace("Z", "+00:00")).timestamp()
    else:
        # Le format syslog classique n'indique pas l'année.
        year = year or datetime.now().year
        parsed = datetime.strptime(f"{year} {match['syslog']}", "%Y %b %d %H:%M:%S")
        timestamp = parsed.timestamp()

    return AuthEvent(
        timestamp=timestamp,
        src_ip=match["ip"],
        username=match["user"],
        service="ssh",
        success=match["result"] == "Accepted",
    )


class LogFollower:
    """Lit les nouvelles lignes d'un fichier journal, comme `tail -F`.

    Gère la rotation (nouveau fichier) et la troncature. Non bloquant :
    on appelle read_new_lines() régulièrement.
    """

    def __init__(self, path: str, from_start: bool = False) -> None:
        self.path = path
        self._file = None
        self._inode: int | None = None
        self._buffer = ""
        self._open(seek_end=not from_start)

    def _open(self, seek_end: bool) -> None:
        try:
            self._file = open(self.path, encoding="utf-8", errors="replace")
        except FileNotFoundError:
            self._file = None
            self._inode = None
            return
        self._inode = os.fstat(self._file.fileno()).st_ino
        if seek_end:
            self._file.seek(0, os.SEEK_END)

    def read_new_lines(self) -> list[str]:
        if self._file is None:
            self._open(seek_end=False)
            if self._file is None:
                return []

        try:
            stat = os.stat(self.path)
        except FileNotFoundError:
            stat = None

        lines = self._read_complete_lines()

        if stat is not None and stat.st_ino != self._inode:
            # Rotation : on finit l'ancien fichier puis on passe au nouveau.
            self.close()
            self._open(seek_end=False)
            lines += self._read_complete_lines()
        elif stat is not None and stat.st_size < self._file.tell():
            # Troncature (ex. `> auth.log`) : on recommence au début.
            self._file.seek(0)
            self._buffer = ""
            lines += self._read_complete_lines()
        return lines

    def _read_complete_lines(self) -> list[str]:
        if self._file is None:
            return []
        self._buffer += self._file.read()
        *complete, self._buffer = self._buffer.split("\n")
        return [line for line in complete if line]

    def close(self) -> None:
        if self._file is not None:
            self._file.close()
        self._file = None
        self._buffer = ""
