"""Notifications des alertes graves par e-mail (SMTP) et Telegram.

Configuration par variables d'environnement (voir .env.example) :
  E-mail   : PILOTSEC_SMTP_HOST, PILOTSEC_SMTP_PORT, PILOTSEC_SMTP_USER, PILOTSEC_SMTP_PASSWORD,
             PILOTSEC_MAIL_FROM, PILOTSEC_MAIL_TO
  Telegram : PILOTSEC_TELEGRAM_TOKEN, PILOTSEC_TELEGRAM_CHAT_ID

Les envois se font dans un thread à part : un serveur lent ne ralentit jamais la détection.
"""
from __future__ import annotations

import json
import logging
import os
import queue
import smtplib
import ssl
import threading
import time
import urllib.request
from collections.abc import Callable
from datetime import datetime
from email.message import EmailMessage

from pilotsec.models import Alert, Severity

log = logging.getLogger(__name__)

ATTACK_LABELS = {
    "scan_de_ports": "Scan de ports",
    "force_brute": "Force brute",
    "connexion_apres_force_brute": "Compte compromis",
    "injection_sql": "Injection SQL",
    "xss": "Attaque XSS",
    "syn_flood": "SYN flood",
    "ping_flood": "Ping flood",
    "usurpation_arp": "Usurpation ARP",
    "ip_malveillante": "IP malveillante",
    "connexion_vers_ip_malveillante": "Contact avec une IP malveillante",
    "comportement_anormal": "Comportement anormal (IA)",
}


def format_message(alert: Alert) -> tuple[str, str]:
    """(sujet, texte). Le sujet ne contient que des valeurs sûres (pas de texte de l'attaquant)."""
    label = ATTACK_LABELS.get(alert.attack_type, alert.attack_type)
    subject = f"[PilotSec] {alert.severity.value.upper()} — {label} depuis {alert.src_ip}"
    when = datetime.fromtimestamp(alert.timestamp).strftime("%d/%m/%Y %H:%M:%S")
    text = (
        f"Gravité : {alert.severity.value}\n"
        f"Attaque : {label}\n"
        f"IP : {alert.src_ip}\n"
        f"Heure : {when}\n\n"
        f"{alert.description}\n\n"
        "Détails et blocage : tableau de bord PilotSec."
    )
    return subject, text


class EmailSender:
    name = "e-mail"

    def __init__(self, host: str, port: int, user: str, password: str, sender: str, to: list[str],
                 smtp_factory: Callable | None = None) -> None:
        self.host, self.port, self.user, self.password = host, port, user, password
        self.sender, self.to = sender, to
        self._smtp_factory = smtp_factory

    def send(self, subject: str, text: str) -> None:
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = self.sender
        msg["To"] = ", ".join(self.to)
        msg.set_content(text)
        context = ssl.create_default_context()
        if self._smtp_factory:
            smtp = self._smtp_factory(self.host, self.port)
        elif self.port == 465:
            smtp = smtplib.SMTP_SSL(self.host, self.port, context=context, timeout=20)
        else:
            smtp = smtplib.SMTP(self.host, self.port, timeout=20)
        with smtp:
            if self.port != 465 and not self._smtp_factory:
                smtp.starttls(context=context)
            if self.user:
                smtp.login(self.user, self.password)
            smtp.send_message(msg)


class TelegramSender:
    name = "Telegram"

    def __init__(self, token: str, chat_id: str, opener: Callable = urllib.request.urlopen) -> None:
        self.token, self.chat_id, self._open = token, chat_id, opener

    def send(self, subject: str, text: str) -> None:
        # Sans parse_mode : le texte est affiché tel quel, aucune mise en forme injectable.
        body = json.dumps({"chat_id": self.chat_id, "text": f"{subject}\n\n{text}"[:4000]}).encode()
        request = urllib.request.Request(
            f"https://api.telegram.org/bot{self.token}/sendMessage",
            data=body, method="POST", headers={"Content-Type": "application/json"},
        )
        with self._open(request, timeout=20) as resp:
            if resp.status != 200:
                raise OSError(f"Telegram a répondu {resp.status}")


def senders_from_env(env: dict | None = None) -> list:
    env = os.environ if env is None else env
    senders = []
    if env.get("PILOTSEC_SMTP_HOST") and env.get("PILOTSEC_MAIL_TO"):
        senders.append(EmailSender(
            host=env["PILOTSEC_SMTP_HOST"],
            port=int(env.get("PILOTSEC_SMTP_PORT", "587")),
            user=env.get("PILOTSEC_SMTP_USER", ""),
            password=env.get("PILOTSEC_SMTP_PASSWORD", ""),
            sender=env.get("PILOTSEC_MAIL_FROM") or env.get("PILOTSEC_SMTP_USER", "pilotsec@localhost"),
            to=[a.strip() for a in env["PILOTSEC_MAIL_TO"].split(",") if a.strip()],
        ))
    if env.get("PILOTSEC_TELEGRAM_TOKEN") and env.get("PILOTSEC_TELEGRAM_CHAT_ID"):
        senders.append(TelegramSender(env["PILOTSEC_TELEGRAM_TOKEN"], env["PILOTSEC_TELEGRAM_CHAT_ID"]))
    return senders


class Notifier:
    """Gestionnaire d'alertes : envoie les alertes graves, avec une limite anti-spam.

    Au-delà de `max_per_minute` messages, les alertes sont comptées et résumées dans
    un seul message à la minute suivante (une attaque massive ne noie pas la boîte mail).
    """

    def __init__(self, senders: list, min_severity: Severity = Severity.HIGH, max_per_minute: int = 5,
                 background: bool = True, clock: Callable[[], float] = time.monotonic) -> None:
        self.senders = senders
        self.min_severity = min_severity
        self.max_per_minute = max_per_minute
        self.clock = clock
        self.sent = 0
        self.failures = 0
        self._window_start = clock()
        self._in_window = 0
        self._skipped = 0
        self._lock = threading.Lock()
        self._queue: queue.Queue | None = None
        if background:
            self._queue = queue.Queue(maxsize=1000)
            threading.Thread(target=self._worker, daemon=True, name="notifier").start()

    def __call__(self, alert: Alert) -> None:
        if not self.senders or alert.severity.rank < self.min_severity.rank:
            return
        with self._lock:
            now = self.clock()
            if now - self._window_start >= 60:
                if self._skipped:
                    self._dispatch(("[PilotSec] Alertes supplémentaires",
                                    f"{self._skipped} autre(s) alerte(s) grave(s) non envoyée(s) "
                                    "(limite anti-spam). Voir le tableau de bord."))
                self._window_start, self._in_window, self._skipped = now, 0, 0
            if self._in_window >= self.max_per_minute:
                self._skipped += 1
                return
            self._in_window += 1
        self._dispatch(format_message(alert))

    def _dispatch(self, message: tuple[str, str]) -> None:
        if self._queue is None:
            self._send(message)
            return
        try:
            self._queue.put_nowait(message)
        except queue.Full:
            log.warning("File de notifications pleine : message abandonné")

    def _worker(self) -> None:
        while True:
            message = self._queue.get()
            try:
                self._send(message)
            finally:
                self._queue.task_done()

    def _send(self, message: tuple[str, str]) -> None:
        subject, text = message
        for sender in self.senders:
            try:
                sender.send(subject, text)
                self.sent += 1
            except Exception as exc:  # un canal en panne ne bloque pas les autres
                self.failures += 1
                log.warning("Échec d'envoi par %s : %s", sender.name, exc)

    def flush(self, timeout: float = 10) -> None:
        """Attend la fin des envois en cours (à l'arrêt du programme)."""
        if self._queue is None:
            return
        deadline = time.monotonic() + timeout
        while self._queue.unfinished_tasks and time.monotonic() < deadline:
            time.sleep(0.05)
