// Tableau de bord PilotSec. Toutes les données passent par textContent (jamais innerHTML) :
// les alertes contiennent des valeurs choisies par l'attaquant (noms d'utilisateur…).
"use strict";

const CSRF = document.querySelector('meta[name="csrf-token"]').content;
const MODE_IPS = document.getElementById("mode").classList.contains("mode-ips");
const ATTACK_LABELS = {
  scan_de_ports: "Scan de ports",
  force_brute: "Force brute",
  connexion_apres_force_brute: "Compromission",
  injection_sql: "Injection SQL",
  xss: "XSS",
  syn_flood: "SYN flood",
  ping_flood: "Ping flood",
  usurpation_arp: "Usurpation ARP",
  ip_malveillante: "IP malveillante",
  connexion_vers_ip_malveillante: "Contact IP malveillante",
  comportement_anormal: "Anomalie (IA)",
};

// Familles d'attaque pour le graphique. Ordre FIXE : une famille garde toujours sa couleur.
const FAMILIES = [
  { name: "Reconnaissance", color: "--series-1", types: ["scan_de_ports"] },
  { name: "Force brute", color: "--series-2", types: ["force_brute", "connexion_apres_force_brute"] },
  { name: "Web (SQL, XSS)", color: "--series-3", types: ["injection_sql", "xss"] },
  { name: "Déni de service", color: "--series-4", types: ["syn_flood", "ping_flood"] },
  { name: "Liste noire", color: "--series-5", types: ["ip_malveillante", "connexion_vers_ip_malveillante"] },
  { name: "Réseau local", color: "--series-6", types: ["usurpation_arp"] },
  { name: "Anomalies (IA)", color: "--series-7", types: ["comportement_anormal"] },
];
const OTHER_FAMILY = { name: "Autre", color: "--muted", types: [] };
const LEVEL_CLASSES = { "définitif": "level-definitif", "blocage 1 h": "level-1h", "blocage 10 min": "level-10min" };

const css = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();
const charts = {};
let aiEnabled = false;

function familyOf(type) {
  return FAMILIES.find((f) => f.types.includes(type)) || OTHER_FAMILY;
}

function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined && text !== null) node.textContent = String(text);
  if (className) node.className = className;
  return node;
}

function fmtTime(ts) {
  return new Date(ts * 1000).toLocaleString("fr-FR");
}

function fmtExpiry(expiresAt, now) {
  if (expiresAt === null) return "définitif";
  const minutes = Math.max(0, Math.round((expiresAt - now) / 60));
  return minutes < 1 ? "< 1 min" : `dans ${minutes} min`;
}

async function api(method, path, body) {
  const resp = await fetch(path, {
    method,
    headers: { "Content-Type": "application/json", "X-CSRF-Token": CSRF },
    body: body ? JSON.stringify(body) : undefined,
    credentials: "same-origin",
  });
  if (resp.status === 401) { window.location = "/login"; throw new Error("non connecté"); }
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) throw new Error(data.error || `erreur ${resp.status}`);
  return data;
}

function replaceRows(tbody, rows, emptyText, colspan) {
  tbody.replaceChildren(...(rows.length ? rows : [emptyRow(emptyText, colspan)]));
}

function emptyRow(text, colspan) {
  const tr = el("tr");
  const td = el("td", text, "muted");
  td.colSpan = colspan;
  tr.append(td);
  return tr;
}

function blockButton(ip) {
  if (!MODE_IPS) return el("td");
  const td = el("td");
  const btn = el("button", "Bloquer", "small");
  btn.addEventListener("click", () => blockIp(ip, 60));
  td.append(btn);
  return td;
}

function hourBuckets(now) {
  const current = Math.floor(now / 3600) * 3600;
  return Array.from({ length: 24 }, (_, i) => current - (23 - i) * 3600);
}

function setupCharts() {
  if (!window.Chart || charts.hourly) return;
  Chart.defaults.color = css("--muted");
  Chart.defaults.borderColor = css("--border");
  Chart.defaults.font.family = "system-ui, sans-serif";
  const surface = css("--panel");
  const tooltip = { backgroundColor: css("--bg"), borderColor: css("--border"), borderWidth: 1,
                    titleColor: css("--text"), bodyColor: css("--text"), padding: 10 };

  charts.hourly = new Chart(document.getElementById("chart-hourly"), {
    type: "bar",
    data: {
      labels: [],
      datasets: [...FAMILIES, OTHER_FAMILY].map((f) => ({
        label: f.name, data: [], backgroundColor: css(f.color),
        borderColor: surface, borderWidth: { top: 2 }, borderRadius: 4, borderSkipped: "bottom",
        maxBarThickness: 28,
      })),
    },
    options: {
      maintainAspectRatio: false, animation: false,
      interaction: { mode: "index", intersect: false },
      plugins: {
        legend: { position: "top", align: "start",
                  labels: { boxWidth: 10, boxHeight: 10, useBorderRadius: true, borderRadius: 2,
                            filter: (item, data) => data.datasets[item.datasetIndex].data.some((v) => v > 0) } },
        tooltip: { ...tooltip, filter: (item) => item.raw > 0 },
      },
      scales: {
        x: { stacked: true, grid: { display: false } },
        y: { stacked: true, beginAtZero: true, ticks: { precision: 0 }, grid: { color: css("--border") } },
      },
    },
  });

  charts.types = new Chart(document.getElementById("chart-types"), {
    type: "bar",
    data: { labels: [], datasets: [{ label: "Alertes", data: [], backgroundColor: css("--series-1"),
                                     borderRadius: 4, borderSkipped: "start", maxBarThickness: 18 }] },
    options: {
      indexAxis: "y", maintainAspectRatio: false, animation: false,
      plugins: { legend: { display: false }, tooltip },
      scales: {
        x: { beginAtZero: true, ticks: { precision: 0 }, grid: { color: css("--border") } },
        y: { grid: { display: false } },
      },
    },
  });
}

function renderCharts(data) {
  setupCharts();
  if (!charts.hourly) return;

  const buckets = hourBuckets(data.now);
  const index = new Map(buckets.map((h, i) => [h, i]));
  const families = [...FAMILIES, OTHER_FAMILY];
  const series = families.map(() => new Array(buckets.length).fill(0));
  const byType = {};
  for (const row of data.hourly) {
    byType[row.attack_type] = (byType[row.attack_type] || 0) + row.n;
    const i = index.get(row.hour);
    if (i !== undefined) series[families.indexOf(familyOf(row.attack_type))][i] += row.n;
  }
  charts.hourly.data.labels = buckets.map((h) => `${new Date(h * 1000).getHours()} h`);
  charts.hourly.data.datasets.forEach((ds, i) => { ds.data = series[i]; });
  charts.hourly.update("none");

  const types = Object.entries(byType).sort((a, b) => b[1] - a[1]);
  charts.types.data.labels = types.map(([t]) => ATTACK_LABELS[t] || t);
  charts.types.data.datasets[0].data = types.map(([, n]) => n);
  charts.types.update("none");
}

function renderRisk(rows) {
  replaceRows(document.getElementById("risk"), rows.map((r) => {
    const tr = el("tr");
    const scoreCell = el("td");
    const wrap = el("div", null, "score");
    const bar = el("div", null, "score-bar");
    const fill = el("span");
    fill.style.width = `${Math.min(100, r.score)}%`;
    bar.append(fill);
    wrap.append(el("span", Math.round(r.score), "mono"), bar);
    scoreCell.append(wrap);
    tr.append(
      el("td", r.ip, "mono"),
      scoreCell,
      el("td", r.level, `level ${LEVEL_CLASSES[r.level] || ""}`),
      r.blocked ? el("td", "bloquée", "muted") : blockButton(r.ip),
    );
    return tr;
  }), "Aucune IP suspecte.", 4);
}

function actionsCell(alert, blocked) {
  const td = el("td", null, "actions");
  if (aiEnabled) {
    const btn = el("button", "Expliquer", "small secondary");
    btn.addEventListener("click", () => explainAlert(alert, btn));
    td.append(btn);
  }
  if (blocked.has(alert.src_ip)) td.append(el("span", " bloquée", "muted"));
  else if (!alert.blockable) td.append(el("span", " IP usurpée", "muted"));
  else if (MODE_IPS) {
    const btn = el("button", "Bloquer", "small");
    btn.addEventListener("click", () => blockIp(alert.src_ip, 60));
    td.append(btn);
  }
  return td;
}

async function explainAlert(alert, button) {
  const panel = document.getElementById("explain-panel");
  const text = document.getElementById("explain-text");
  panel.hidden = false;
  document.getElementById("explain-alert").textContent =
    `${ATTACK_LABELS[alert.attack_type] || alert.attack_type} — ${alert.src_ip} — ${fmtTime(alert.ts)}`;
  document.getElementById("explain-meta").textContent = "";
  text.textContent = "Analyse en cours…";
  button.disabled = true;
  panel.scrollIntoView({ behavior: "smooth", block: "nearest" });
  try {
    const data = await api("POST", `/api/alerts/${alert.id}/explain`);
    text.textContent = data.text;  // texte brut : jamais interprété comme du HTML
    document.getElementById("explain-meta").textContent = `— Groq · ${data.model}${data.cached ? " · déjà généré" : ""}`;
  } catch (err) {
    text.textContent = `Impossible d'obtenir l'explication : ${err.message}`;
  } finally {
    button.disabled = false;
  }
}

document.getElementById("explain-close").addEventListener("click", () => {
  document.getElementById("explain-panel").hidden = true;
});

function render(data) {
  aiEnabled = data.ai_enabled;
  const s = data.stats;
  document.getElementById("stat-total").textContent = s.total_alerts;
  document.getElementById("stat-critique").textContent = s.by_severity.critique || 0;
  document.getElementById("stat-haute").textContent = s.by_severity.haute || 0;
  document.getElementById("stat-blocks").textContent = s.active_blocks;

  const blocked = new Set(data.blocks.map((b) => b.ip));

  replaceRows(document.getElementById("alerts"), data.alerts.map((a) => {
    const tr = el("tr");
    tr.append(
      el("td", fmtTime(a.ts)),
      (() => { const td = el("td"); td.append(el("span", a.severity, `badge sev-${a.severity}`)); return td; })(),
      el("td", a.src_ip, "mono"),
      el("td", ATTACK_LABELS[a.attack_type] || a.attack_type),
      el("td", a.description),
      actionsCell(a, blocked),
    );
    return tr;
  }), "Aucune alerte pour le moment.", 6);

  replaceRows(document.getElementById("blocks"), data.blocks.map((b) => {
    const tr = el("tr");
    const action = el("td");
    if (MODE_IPS) {
      const btn = el("button", "Débloquer", "small secondary");
      btn.addEventListener("click", () => unblockIp(b.ip));
      action.append(btn);
    }
    tr.append(el("td", b.ip, "mono"), el("td", b.reason), el("td", fmtExpiry(b.expires_at, data.now)), action);
    return tr;
  }), "Aucune IP bloquée.", 4);

  renderRisk(data.risk);
  renderCharts(data);
}

async function refresh() {
  const status = document.getElementById("status");
  try {
    render(await api("GET", "/api/summary"));
    status.textContent = `Mis à jour à ${new Date().toLocaleTimeString("fr-FR")}`;
  } catch (err) {
    status.textContent = `Erreur : ${err.message}`;
  }
}

function showBlockError(message) {
  const p = document.getElementById("block-error");
  if (!p) return;
  p.textContent = message || "";
  p.hidden = !message;
}

async function blockIp(ip, minutes) {
  try {
    await api("POST", "/api/blocks", { ip, minutes });
    showBlockError("");
  } catch (err) {
    showBlockError(err.message);
  }
  refresh();
}

async function unblockIp(ip) {
  if (!confirm(`Débloquer ${ip} ?`)) return;
  try { await api("DELETE", `/api/blocks/${encodeURIComponent(ip)}`); } catch (err) { showBlockError(err.message); }
  refresh();
}

const form = document.getElementById("block-form");
if (form) {
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    blockIp(form.ip.value.trim(), Number(form.minutes.value)).then(() => form.reset());
  });
}

refresh();
setInterval(refresh, 3000);
