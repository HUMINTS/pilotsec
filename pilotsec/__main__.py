"""Point d'entrée : python -m pilotsec --help"""
from __future__ import annotations

import argparse
import json
import logging
import os
import secrets
import subprocess
import sys
import time

from pilotsec import __version__
from pilotsec.authlog import LogFollower, parse_auth_line
from pilotsec.detectors import (
    ArpSpoofDetector,
    BlacklistDetector,
    BruteForceDetector,
    FloodDetector,
    PortScanDetector,
    WebAttackDetector,
)
from pilotsec.engine import DEFAULT_WHITELIST, DetectionEngine
from pilotsec.models import Severity
from pilotsec.outputs import ConsoleOutput, JsonlOutput
from pilotsec.storage import Store
from pilotsec.whitelist import Whitelist

DEFAULT_AUTH_LOG = "/var/log/auth.log"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="pilotsec", description="PilotSec — mini IDS/IPS")
    p.add_argument("--version", action="version", version=f"PilotSec {__version__}")

    src = p.add_argument_group("sources")
    src.add_argument("--iface", help="interface réseau à écouter (défaut : toutes)")
    src.add_argument("--no-network", action="store_true", help="ne pas capturer le réseau")
    src.add_argument("--auth-log", default=None, help=f"journal SSH à surveiller (défaut : {DEFAULT_AUTH_LOG})")
    src.add_argument("--no-auth-log", action="store_true", help="ne pas lire le journal SSH")
    src.add_argument("--pcap", help="analyser un fichier .pcap puis quitter")
    src.add_argument("--replay-auth-log", help="analyser un fichier auth.log en entier puis quitter")

    det = p.add_argument_group("détection")
    det.add_argument("--scan-ports", type=int, default=20, help="ports différents pour un scan (défaut 20)")
    det.add_argument("--scan-window", type=float, default=10.0, help="fenêtre du scan en s (défaut 10)")
    det.add_argument("--bf-failures", type=int, default=5, help="échecs pour une force brute (défaut 5)")
    det.add_argument("--bf-window", type=float, default=60.0, help="fenêtre de force brute en s (défaut 60)")
    det.add_argument("--syn-rate", type=int, default=200, help="SYN par seconde pour un SYN flood (défaut 200)")
    det.add_argument("--ping-rate", type=int, default=100, help="pings par seconde pour un ping flood (défaut 100)")
    det.add_argument("--blacklist", metavar="FICHIER",
                     help="liste noire d'IP (une par ligne), ex. téléchargée avec --update-blacklist")
    det.add_argument("--update-blacklist", metavar="FICHIER",
                     help="télécharger la liste noire (Spamhaus DROP + abuse.ch Feodo) dans FICHIER puis quitter")
    det.add_argument("--anomaly", action="store_true",
                     help="activer la détection d'anomalies par IA (Isolation Forest)")
    det.add_argument("--anomaly-model", default="pilotsec-anomaly.joblib",
                     help="fichier du modèle d'anomalies (défaut pilotsec-anomaly.joblib)")
    det.add_argument("--anomaly-learn-minutes", type=float, default=30,
                     help="durée d'apprentissage du trafic normal s'il n'y a pas de modèle (défaut 30)")
    det.add_argument("--anomaly-train", metavar="PCAP",
                     help="entraîner le modèle sur un pcap de trafic NORMAL puis quitter")
    det.add_argument("--cooldown", type=float, default=60.0, help="délai avant de répéter une alerte (défaut 60)")
    det.add_argument("--whitelist", nargs="*", default=[], metavar="IP/CIDR",
                     help="IP ou réseaux à ne jamais signaler ni bloquer")

    ips = p.add_argument_group("blocage (IPS)")
    ips.add_argument("--mode", choices=["ids", "ips"], default="ids",
                     help="ids = détecter seulement (défaut) ; ips = détecter et bloquer selon le score de risque "
                          "(30 → 10 min, 60 → 1 h, 100 → définitif)")

    out = p.add_argument_group("sorties")
    out.add_argument("--db", default="pilotsec.db", help="base SQLite (défaut pilotsec.db)")
    out.add_argument("--alerts-file", default="alerts.jsonl", help="fichier des alertes (défaut alerts.jsonl)")
    out.add_argument("--notify-severity", type=Severity.parse, default=Severity.HIGH,
                     help="gravité minimale pour les notifications e-mail/Telegram (défaut haute)")
    out.add_argument("--report", metavar="FICHIER.pdf", help="générer un rapport PDF depuis la base puis quitter")
    out.add_argument("--report-days", type=float, default=7, help="période du rapport en jours (défaut 7)")
    out.add_argument("--no-dashboard", action="store_true", help="ne pas lancer le tableau de bord")
    out.add_argument("--dashboard-only", action="store_true",
                     help="lancer seulement le tableau de bord sur la base existante")
    out.add_argument("--host", default="127.0.0.1", help="adresse du tableau de bord (défaut 127.0.0.1)")
    out.add_argument("--port", type=int, default=8080, help="port du tableau de bord (défaut 8080)")
    out.add_argument("-v", "--verbose", action="store_true")
    return p


def local_ips() -> list[str]:
    """Adresses IP de cette machine, pour ne jamais se bloquer soi-même."""
    try:
        out = subprocess.run(["ip", "-j", "addr"], capture_output=True, text=True, timeout=5).stdout
        return [a["local"] for iface in json.loads(out) for a in iface.get("addr_info", []) if "local" in a]
    except (OSError, ValueError, subprocess.SubprocessError):
        return []


def dashboard_password() -> str:
    password = os.environ.get("PILOTSEC_PASSWORD", "")
    if not password:
        password = secrets.token_urlsafe(12)
        print(f"[*] Mot de passe du tableau de bord (généré) : {password}")
        print("    Pour le choisir : export PILOTSEC_PASSWORD=...")
    return password


def build_engine(args: argparse.Namespace, whitelist: Whitelist, store: Store | None) -> DetectionEngine:
    packet_detectors = [
        PortScanDetector(args.scan_ports, args.scan_window),
        FloodDetector(args.syn_rate, args.ping_rate),
        WebAttackDetector(),
    ]
    if args.blacklist:
        blacklist = BlacklistDetector.from_file(args.blacklist)
        print(f"[*] Liste noire : {len(blacklist)} entrée(s) chargée(s)")
        packet_detectors.append(blacklist)
    if args.anomaly:
        from pilotsec.detectors.anomaly import AnomalyDetector

        anomaly = AnomalyDetector(args.anomaly_model, learn_seconds=args.anomaly_learn_minutes * 60)
        if anomaly.learning:
            print(f"[*] IA anomalies : apprentissage du trafic normal pendant {args.anomaly_learn_minutes:g} min")
        else:
            print(f"[*] IA anomalies : modèle chargé ({args.anomaly_model})")
        packet_detectors.append(anomaly)
    engine = DetectionEngine(
        packet_detectors=packet_detectors,
        auth_detectors=[BruteForceDetector(args.bf_failures, args.bf_window)],
        arp_detectors=[ArpSpoofDetector()],
        whitelist=whitelist,
        cooldown_seconds=args.cooldown,
    )
    engine.on_alert(ConsoleOutput())
    if store is not None:
        engine.on_alert(store.save_alert)
    if args.alerts_file:
        engine.on_alert(JsonlOutput(args.alerts_file))
    return engine


def build_notifier(args: argparse.Namespace):
    from pilotsec.notify import Notifier, senders_from_env

    senders = senders_from_env()
    if not senders:
        return None
    print(f"[*] Notifications ({', '.join(s.name for s in senders)}) à partir de la gravité "
          f"« {args.notify_severity.value} »")
    return Notifier(senders, min_severity=args.notify_severity)


def run_offline(args: argparse.Namespace, engine: DetectionEngine) -> None:
    if args.pcap:
        from pilotsec.capture import read_pcap

        for event in read_pcap(args.pcap):
            engine.handle(event)
    if args.replay_auth_log:
        with open(args.replay_auth_log, encoding="utf-8", errors="replace") as f:
            for line in f:
                if event := parse_auth_line(line):
                    engine.handle_auth(event)


def start_dashboard(args, store, blocker):
    from pilotsec.dashboard import create_app, serve_in_background

    from pilotsec.ai import GroqExplainer

    explainer = GroqExplainer.from_env()
    print(f"[*] Explications IA : {'Groq (' + explainer.model + ')' if explainer else 'désactivées (GROQ_API_KEY absente)'}")
    app = create_app(store, password=dashboard_password(), blocker=blocker, explainer=explainer)
    server = serve_in_background(app, args.host, args.port)
    print(f"[*] Tableau de bord : http://{args.host}:{args.port}")
    return server


def run_live(args: argparse.Namespace, engine: DetectionEngine, store: Store, whitelist: Whitelist) -> int:
    is_root = not hasattr(os, "geteuid") or os.geteuid() == 0
    if not is_root and (not args.no_network or args.mode == "ips"):
        print("Erreur : la capture réseau et le blocage demandent les droits root (sudo). "
              "Sinon : --no-network --mode ids.", file=sys.stderr)
        return 2

    follower = None
    if not args.no_auth_log:
        path = args.auth_log or DEFAULT_AUTH_LOG
        if os.path.exists(path) and not os.access(path, os.R_OK):
            print(f"Erreur : impossible de lire {path} (droits insuffisants).", file=sys.stderr)
            return 2
        follower = LogFollower(path)
        print(f"[*] Surveillance du journal {path}")
    if args.no_network and follower is None:
        print("Erreur : aucune source à surveiller.", file=sys.stderr)
        return 2

    blocker = None
    if args.mode == "ips":
        from pilotsec.blocker import Blocker, IptablesBackend
        from pilotsec.risk import RiskResponder

        blocker = Blocker(IptablesBackend(), store, whitelist, protected_ips=local_ips())
        blocker.start()
        # Après store.save_alert (enregistré dans build_engine) : le score lit la base.
        engine.on_alert(RiskResponder(blocker, store))
        print("[*] Mode IPS : blocage selon le score de risque (30 → 10 min, 60 → 1 h, 100 → définitif)")
    else:
        print("[*] Mode IDS : détection seule")

    notifier = build_notifier(args)
    if notifier is not None:
        engine.on_alert(notifier)

    sniffer = None
    server = None
    try:
        if not args.no_network:
            from pilotsec.capture import start_live_capture

            sniffer = start_live_capture(engine.handle, iface=args.iface)
            print(f"[*] Capture réseau sur {args.iface or 'toutes les interfaces'}")
        if not args.no_dashboard:
            server = start_dashboard(args, store, blocker)

        print("[*] PilotSec démarré — Ctrl+C pour arrêter")
        while True:
            if follower is not None:
                for line in follower.read_new_lines():
                    if event := parse_auth_line(line):
                        engine.handle_auth(event)
            if blocker is not None:
                for ip in blocker.expire():
                    print(f"[*] Fin du blocage : {ip}")
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        if sniffer is not None:
            sniffer.stop()
        if server is not None:
            server.shutdown()
        if follower is not None:
            follower.close()
        if blocker is not None:
            blocker.stop()  # retire les règles iptables ; elles reviendront au redémarrage
            print("[*] Règles iptables retirées")
        if notifier is not None:
            notifier.flush()
    return 0


def run_dashboard_only(args: argparse.Namespace, store: Store) -> int:
    server = start_dashboard(args, store, blocker=None)
    print("[*] Ctrl+C pour arrêter")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
    return 0


def train_anomaly_model(args: argparse.Namespace) -> int:
    from pilotsec.capture import read_pcap
    from pilotsec.detectors.anomaly import AnomalyDetector
    from pilotsec.models import PacketInfo

    detector = AnomalyDetector(None, learn_seconds=float("inf"))
    last = None
    for event in read_pcap(args.anomaly_train):
        if isinstance(event, PacketInfo):
            detector.process_packet(event)
            last = event.timestamp
    if last is not None:
        detector.close_window(end=last)
    try:
        detector.fit()
    except ValueError as exc:
        print(f"Erreur : {exc}. Utilisez une capture plus longue.", file=sys.stderr)
        return 1
    detector.save(args.anomaly_model)
    print(f"[*] Modèle d'anomalies enregistré : {args.anomaly_model}")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.WARNING,
                        format="%(levelname)s %(name)s: %(message)s")
    if not args.verbose:
        logging.getLogger("werkzeug").setLevel(logging.WARNING)  # pas une ligne par requête
    try:
        whitelist = Whitelist([*DEFAULT_WHITELIST, *args.whitelist])
    except ValueError as exc:
        print(f"Erreur : liste blanche invalide ({exc})", file=sys.stderr)
        return 2

    if args.update_blacklist:
        from pilotsec.detectors.blacklist import download_blacklist

        try:
            counts = download_blacklist(args.update_blacklist)
        except ValueError as exc:
            print(f"Erreur : téléchargement impossible ({exc})", file=sys.stderr)
            return 1
        detail = ", ".join(f"{name} : {n}" for name, n in counts.items())
        print(f"[*] Liste noire enregistrée dans {args.update_blacklist} ({detail})")
        return 0

    if args.anomaly_train:
        return train_anomaly_model(args)

    store = Store(args.db) if args.db else None
    try:
        if args.report:
            if store is None:
                print("Erreur : --report demande --db.", file=sys.stderr)
                return 2
            from pilotsec.report import build_report

            with open(args.report, "wb") as f:
                f.write(build_report(store, days=args.report_days))
            print(f"[*] Rapport enregistré : {args.report}")
            return 0

        if args.dashboard_only:
            if store is None:
                print("Erreur : --dashboard-only demande --db.", file=sys.stderr)
                return 2
            return run_dashboard_only(args, store)

        engine = build_engine(args, whitelist, store)
        if args.pcap or args.replay_auth_log:
            if args.mode == "ips":
                print("[*] Analyse de fichiers : aucun blocage n'est appliqué.")
            run_offline(args, engine)
            code = 0
        else:
            if store is None:
                print("Erreur : le mode direct demande une base (--db).", file=sys.stderr)
                return 2
            code = run_live(args, engine, store, whitelist)
        print(f"[*] {engine.alert_count} alerte(s), {engine.suppressed} doublon(s) ignoré(s)")
        return code
    finally:
        if store is not None:
            store.close()


if __name__ == "__main__":
    sys.exit(main())
