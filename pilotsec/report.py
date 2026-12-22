"""Rapport PDF de sécurité (quotidien, hebdomadaire, mensuel)."""
from __future__ import annotations

import os
import time
from collections import Counter
from datetime import datetime

from fpdf import FPDF
from fpdf.fonts import FontFace

from pilotsec.notify import ATTACK_LABELS
from pilotsec.risk import LOOKBACK_SECONDS, compute_scores, level_name
from pilotsec.storage import Store

FONT_DIRS = ["/usr/share/fonts/truetype/dejavu", "/usr/share/fonts/dejavu"]
BLUE = (37, 125, 224)      # couleur de série validée pour un fond clair
INK, MUTED, RULE = (25, 25, 25), (102, 102, 102), (220, 224, 230)

# Conseils affichés quand ce type d'attaque apparaît dans la période
RECOMMENDATIONS = {
    "connexion_apres_force_brute": "Compte compromis : changez immédiatement le mot de passe du compte visé, "
                                   "fermez ses sessions ouvertes et vérifiez les fichiers modifiés.",
    "connexion_vers_ip_malveillante": "Une machine contacte un serveur malveillant : isolez-la du réseau et "
                                      "analysez-la avec un antivirus avant toute reconnexion.",
    "force_brute": "Force brute SSH : désactivez la connexion par mot de passe (clés SSH uniquement) et "
                   "interdisez la connexion directe de root.",
    "injection_sql": "Injection SQL : utilisez des requêtes préparées dans l'application web et vérifiez "
                     "les journaux de la base de données.",
    "xss": "XSS : échappez toutes les données affichées par le site et ajoutez un en-tête "
           "Content-Security-Policy.",
    "syn_flood": "SYN flood : activez les SYN cookies (net.ipv4.tcp_syncookies=1) et limitez le débit "
                 "des nouvelles connexions.",
    "ping_flood": "Ping flood : limitez le débit des requêtes ICMP dans le pare-feu.",
    "usurpation_arp": "Usurpation ARP : fixez l'adresse MAC de la passerelle (ARP statique) ou activez la "
                      "protection DAI sur le commutateur.",
    "ip_malveillante": "Trafic d'IP malveillantes : gardez la liste noire à jour (--update-blacklist chaque jour).",
    "scan_de_ports": "Scans de ports : fermez les services inutiles ; seuls les ports nécessaires doivent "
                     "être ouverts.",
    "comportement_anormal": "Comportements anormaux : vérifiez ces IP à la main ; si c'est du trafic légitime, "
                            "refaites l'apprentissage du modèle.",
}


class ReportPDF(FPDF):
    def __init__(self) -> None:
        super().__init__(format="A4")
        self.set_margins(18, 18, 18)
        self.set_auto_page_break(True, margin=18)
        self.unicode = self._load_fonts()

    def _load_fonts(self) -> bool:
        for directory in FONT_DIRS:
            regular = os.path.join(directory, "DejaVuSans.ttf")
            bold = os.path.join(directory, "DejaVuSans-Bold.ttf")
            if os.path.exists(regular) and os.path.exists(bold):
                self.add_font("DejaVu", "", regular)
                self.add_font("DejaVu", "B", bold)
                return True
        return False

    def font(self, size: float, bold: bool = False) -> None:
        self.set_font("DejaVu" if self.unicode else "Helvetica", "B" if bold else "", size)

    def txt(self, text: str) -> str:
        """Sans police Unicode, remplace les caractères hors Latin-1 (— ≈ …)."""
        if self.unicode:
            return text
        return text.replace("—", "-").replace("…", "...").replace("≈", "~").encode(
            "latin-1", "replace").decode("latin-1")

    def footer(self) -> None:
        self.set_y(-12)
        self.font(8)
        self.set_text_color(*MUTED)
        self.cell(0, 6, self.txt(f"PilotSec — page {self.page_no()}/{{nb}}"), align="C")

    def heading(self, text: str) -> None:
        self.ln(4)
        self.font(13, bold=True)
        self.set_text_color(*INK)
        self.cell(0, 8, self.txt(text), new_x="LMARGIN", new_y="NEXT")
        self.set_draw_color(*RULE)
        self.line(self.l_margin, self.get_y(), self.w - self.r_margin, self.get_y())
        self.ln(3)

    def paragraph(self, text: str, size: float = 10, color=INK) -> None:
        self.font(size)
        self.set_text_color(*color)
        self.multi_cell(0, 5.2, self.txt(text), align="L", new_x="LMARGIN", new_y="NEXT")

    def table_rows(self, header: list[str], rows: list[list[str]], widths: tuple) -> None:
        self.font(9)
        self.set_text_color(*INK)
        self.set_draw_color(*RULE)
        self.set_fill_color(255, 255, 255)  # sinon la couleur du graphique remplit les lignes
        head_style = FontFace(emphasis="BOLD", color=MUTED, fill_color=(245, 247, 250))
        with self.table(col_widths=widths, headings_style=head_style, line_height=5.5,
                        borders_layout="HORIZONTAL_LINES", text_align="LEFT") as table:
            table.row([self.txt(h) for h in header])
            for r in rows:
                table.row([self.txt(str(c)) for c in r])
        self.ln(2)

    def bar_chart(self, labels: list[str], values: list[int], height: float = 45) -> None:
        """Histogramme simple : une seule série, donc une seule couleur et pas de légende."""
        x0, y0 = self.l_margin + 8, self.get_y() + 2
        width = self.w - self.l_margin - self.r_margin - 8
        top = max(values) if values and max(values) > 0 else 1
        n = max(len(values), 1)
        slot = width / n
        bar_w = min(slot * 0.7, 12)
        self.font(7)
        self.set_text_color(*MUTED)
        self.set_draw_color(*RULE)
        for frac in (0, 0.5, 1):  # lignes de repère discrètes
            y = y0 + height * (1 - frac)
            self.line(x0, y, x0 + width, y)
            self.set_xy(self.l_margin - 2, y - 2)
            self.cell(9, 4, str(round(top * frac)), align="R")
        self.set_fill_color(*BLUE)
        step = max(1, n // 12)  # pas plus de 12 étiquettes sous l'axe
        for i, (label, value) in enumerate(zip(labels, values)):
            x = x0 + i * slot + (slot - bar_w) / 2
            h = height * value / top
            if h > 0:
                self.rect(x, y0 + height - h, bar_w, h, style="F")
            if i % step == 0:
                self.set_xy(x0 + i * slot, y0 + height + 1)
                self.cell(slot, 4, self.txt(label), align="C")
        self.set_fill_color(255, 255, 255)
        self.set_y(y0 + height + 8)


def fmt(ts: float | None) -> str:
    return datetime.fromtimestamp(ts).strftime("%d/%m %H:%M") if ts else "—"


def build_report(store: Store, days: float = 7, now: float | None = None) -> bytes:
    now = now if now is not None else time.time()
    since = now - days * 86400
    stats = store.stats(since=since)
    pdf = ReportPDF()
    pdf.alias_nb_pages()
    pdf.add_page()

    # --- en-tête ----------------------------------------------------------------
    pdf.font(20, bold=True)
    pdf.set_text_color(*INK)
    pdf.cell(0, 10, pdf.txt("PilotSec — Rapport de sécurité"), new_x="LMARGIN", new_y="NEXT")
    period = "dernières 24 heures" if days == 1 else f"{days:g} derniers jours"
    pdf.paragraph(f"Période : {period}, du {fmt(since)} au {fmt(now)}. "
                  f"Généré le {datetime.fromtimestamp(now).strftime('%d/%m/%Y à %H:%M')}.", 9, MUTED)

    # --- résumé -----------------------------------------------------------------
    blocks = store.blocks_since(since)
    sev = stats["by_severity"]
    attackers = len(stats["top_attackers"])
    pdf.heading("Résumé")
    if stats["total_alerts"] == 0:
        pdf.paragraph("Aucune alerte sur la période. Rien à signaler.")
    else:
        pdf.paragraph(
            f"{stats['total_alerts']} alerte(s), dont {sev.get('critique', 0)} critique(s) et "
            f"{sev.get('haute', 0)} haute(s). {len(blocks)} blocage(s) d'IP. "
            f"{'Au moins ' if attackers == 10 else ''}{attackers} IP à l'origine d'alertes."
        )
        if sev.get("critique"):
            pdf.paragraph("Des alertes critiques demandent une action immédiate : voir les recommandations "
                          "en fin de rapport.", 10, (180, 30, 30))

    # --- évolution --------------------------------------------------------------
    hourly = store.hourly_counts(since)
    if hourly:
        pdf.heading("Évolution des alertes")
        if days <= 1:
            buckets = [int(now // 3600) * 3600 - (23 - i) * 3600 for i in range(24)]
            counts = Counter()
            for row in hourly:
                counts[row["hour"]] += row["n"]
            labels = [f"{datetime.fromtimestamp(h).hour} h" for h in buckets]
            values = [counts[h] for h in buckets]
        else:
            n_days = int(min(days, 62))
            today = datetime.fromtimestamp(now).date()
            day_keys = [datetime.fromtimestamp(now - (n_days - 1 - i) * 86400).date() for i in range(n_days)]
            counts = Counter()
            for row in hourly:
                counts[datetime.fromtimestamp(row["hour"]).date()] += row["n"]
            labels = ["auj." if d == today else d.strftime("%d/%m") for d in day_keys]
            values = [counts[d] for d in day_keys]
        pdf.paragraph("Nombre d'alertes par " + ("heure" if days <= 1 else "jour") + ".", 9, MUTED)
        pdf.bar_chart(labels, values)

    # --- types d'attaque --------------------------------------------------------
    if stats["by_type"]:
        pdf.heading("Types d'attaque")
        total = stats["total_alerts"]
        pdf.table_rows(
            ["Attaque", "Alertes", "Part"],
            [[ATTACK_LABELS.get(t, t), n, f"{100 * n / total:.0f} %"] for t, n in stats["by_type"].items()],
            (60, 20, 20),
        )

    # --- attaquants -------------------------------------------------------------
    if stats["top_attackers"]:
        pdf.heading("Principaux attaquants")
        scores = compute_scores(store.alerts_since(now - LOOKBACK_SECONDS), now)
        active = {b["ip"] for b in store.active_blocks()}
        pdf.table_rows(
            ["IP", "Alertes", "Score actuel", "Réponse", "État"],
            [[a["ip"], a["count"], f"{scores.get(a['ip'], 0):.0f}", level_name(scores.get(a["ip"], 0)),
              "bloquée" if a["ip"] in active else "—"] for a in stats["top_attackers"]],
            (34, 16, 20, 30, 18),
        )

    # --- blocages ---------------------------------------------------------------
    if blocks:
        pdf.heading("Blocages")
        pdf.table_rows(
            ["IP", "Début", "Fin", "Origine", "Raison"],
            [[b["ip"], fmt(b["blocked_at"]),
              "définitif" if b["expires_at"] is None and not b["unblocked_at"] else fmt(b["unblocked_at"] or b["expires_at"]),
              b["source"], b["reason"][:90]] for b in blocks[:30]],
            (28, 20, 20, 14, 70),
        )

    # --- alertes graves ---------------------------------------------------------
    serious = store.list_alerts(limit=20, since=since, severities=["critique", "haute"])
    if serious:
        pdf.heading("Dernières alertes graves")
        pdf.table_rows(
            ["Heure", "Gravité", "IP", "Description"],
            [[fmt(a["ts"]), a["severity"], a["src_ip"], a["description"][:110]] for a in serious],
            (20, 16, 28, 88),
        )

    # --- recommandations --------------------------------------------------------
    advice = [RECOMMENDATIONS[t] for t in RECOMMENDATIONS if t in stats["by_type"]]
    if advice:
        pdf.heading("Recommandations")
        for line in advice:
            pdf.paragraph(f"•  {line}" if pdf.unicode else f"-  {line}")
            pdf.ln(1)

    return bytes(pdf.output())
