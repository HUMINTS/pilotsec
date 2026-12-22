"""Partie IPS : blocage des IP avec iptables / ip6tables.

Toutes les règles de PilotSec vivent dans une chaîne dédiée « PILOTSEC », appelée depuis INPUT.
On ne touche donc jamais aux règles existantes du système, et l'arrêt remet tout propre.
"""
from __future__ import annotations

import ipaddress
import logging
import subprocess
import threading
import time
from collections.abc import Callable, Iterable

from pilotsec.storage import Store
from pilotsec.whitelist import Whitelist, normalize_ip

log = logging.getLogger(__name__)

CHAIN = "PILOTSEC"


class BlockError(Exception):
    """Blocage refusé (IP invalide, protégée, déjà bloquée…)."""


class IptablesBackend:
    """Exécute les commandes iptables. `runner` est remplaçable pour les tests."""

    def __init__(self, runner: Callable = subprocess.run) -> None:
        self._runner = runner
        self._binaries = {4: "iptables", 6: "ip6tables"}

    def _run(self, version: int, *args: str, check: bool = True) -> bool:
        binary = self._binaries.get(version)
        if binary is None:
            return False
        try:
            result = self._runner([binary, "-w", *args], capture_output=True, text=True)
        except FileNotFoundError:
            log.warning("%s introuvable : IPv%d non protégé", binary, version)
            self._binaries.pop(version, None)
            return False
        if result.returncode != 0 and check:
            raise BlockError(f"{binary} {' '.join(args)} : {result.stderr.strip()}")
        return result.returncode == 0

    def setup(self) -> None:
        for v in (4, 6):
            self._run(v, "-N", CHAIN, check=False)          # existe peut-être déjà
            self._run(v, "-F", CHAIN, check=False)
            if not self._run(v, "-C", "INPUT", "-j", CHAIN, check=False):
                self._run(v, "-I", "INPUT", "1", "-j", CHAIN, check=False)

    def teardown(self) -> None:
        for v in (4, 6):
            while self._run(v, "-D", "INPUT", "-j", CHAIN, check=False):
                pass
            self._run(v, "-F", CHAIN, check=False)
            self._run(v, "-X", CHAIN, check=False)

    def block(self, ip: str) -> None:
        version = ipaddress.ip_address(ip).version
        self._run(version, "-I", CHAIN, "-s", ip, "-j", "DROP")

    def unblock(self, ip: str) -> None:
        version = ipaddress.ip_address(ip).version
        self._run(version, "-D", CHAIN, "-s", ip, "-j", "DROP", check=False)


class MemoryBackend:
    """Backend factice (tests, démo sans root) : retient les IP « bloquées »."""

    def __init__(self) -> None:
        self.blocked: set[str] = set()
        self.calls: list[tuple[str, ...]] = []

    def setup(self) -> None:
        self.calls.append(("setup",))

    def teardown(self) -> None:
        self.calls.append(("teardown",))
        self.blocked.clear()

    def block(self, ip: str) -> None:
        self.calls.append(("block", ip))
        self.blocked.add(ip)

    def unblock(self, ip: str) -> None:
        self.calls.append(("unblock", ip))
        self.blocked.discard(ip)


class Blocker:
    def __init__(
        self,
        backend,
        store: Store,
        whitelist: Whitelist | None = None,
        protected_ips: Iterable[str] = (),
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.backend = backend
        self.store = store
        self.whitelist = whitelist or Whitelist()
        # IP de la machine elle-même : on ne se bloque jamais soi-même.
        self.protected_ips = {normalize_ip(ip) for ip in protected_ips}
        self.clock = clock
        self._lock = threading.Lock()

    def start(self) -> None:
        """Prépare la chaîne iptables et réapplique les blocages encore valides."""
        with self._lock:
            self.backend.setup()
            now = self.clock()
            for block in self.store.active_blocks():
                if block["expires_at"] is not None and block["expires_at"] <= now:
                    self.store.mark_unblocked(block["ip"], "expiration", now)
                else:
                    self.backend.block(block["ip"])

    def stop(self) -> None:
        """Retire les règles (les blocages restent en base et reviendront au démarrage)."""
        with self._lock:
            self.backend.teardown()

    def check_blockable(self, ip: str) -> str:
        try:
            ip = normalize_ip(ip)
        except ValueError:
            raise BlockError(f"adresse IP invalide : {ip!r}") from None
        addr = ipaddress.ip_address(ip)
        if addr.is_loopback or addr.is_unspecified or addr.is_multicast or addr.is_link_local:
            raise BlockError(f"{ip} est une adresse spéciale, impossible de la bloquer")
        if ip in self.whitelist:
            raise BlockError(f"{ip} est dans la liste blanche")
        if ip in self.protected_ips:
            raise BlockError(f"{ip} est une adresse de cette machine")
        return ip

    def block(self, ip: str, reason: str, duration: float | None = 600, source: str = "auto",
              extend: bool = False) -> dict:
        """Bloque `ip` pendant `duration` secondes (None = définitif).

        Si l'IP est déjà bloquée : erreur, sauf avec extend=True où le blocage est
        prolongé quand la nouvelle échéance est plus lointaine.
        """
        ip = self.check_blockable(ip)
        with self._lock:
            now = self.clock()
            expires_at = None if duration is None else now + duration
            current = self.store.get_active_block(ip)
            if current:
                if not extend:
                    raise BlockError(f"{ip} est déjà bloquée")
                old = current["expires_at"]
                if old is not None and (expires_at is None or expires_at > old):
                    self.store.set_block_expiry(ip, expires_at, reason)
                return self.store.get_active_block(ip)
            self.backend.block(ip)
            self.store.add_block(ip, reason, source, expires_at, now)
            log.warning("IP bloquée : %s (%s)", ip, reason)
            return self.store.get_active_block(ip)

    def unblock(self, ip: str, by: str = "admin") -> bool:
        try:
            ip = normalize_ip(ip)
        except ValueError:
            return False
        with self._lock:
            if not self.store.get_active_block(ip):
                return False
            self.backend.unblock(ip)
            return self.store.mark_unblocked(ip, by, self.clock())

    def expire(self) -> list[str]:
        """Débloque les IP dont la durée est écoulée. À appeler régulièrement."""
        with self._lock:
            now = self.clock()
            released = []
            for block in self.store.expired_blocks(now):
                self.backend.unblock(block["ip"])
                self.store.mark_unblocked(block["ip"], "expiration", now)
                released.append(block["ip"])
            return released

    def is_blocked(self, ip: str) -> bool:
        return self.store.get_active_block(ip) is not None
