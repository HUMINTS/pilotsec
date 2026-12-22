"""Base SQLite : historique des alertes et des blocages."""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from contextlib import contextmanager

from pilotsec.models import Alert

SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          REAL    NOT NULL,
    attack_type TEXT    NOT NULL,
    src_ip      TEXT    NOT NULL,
    severity    TEXT    NOT NULL,
    description TEXT    NOT NULL,
    details     TEXT    NOT NULL DEFAULT '{}',
    blockable   INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts);
CREATE INDEX IF NOT EXISTS idx_alerts_ip ON alerts(src_ip);

CREATE TABLE IF NOT EXISTS blocks (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    ip            TEXT    NOT NULL,
    reason        TEXT    NOT NULL,
    source        TEXT    NOT NULL,          -- 'auto' (IPS) ou 'manuel' (tableau de bord)
    blocked_at    REAL    NOT NULL,
    expires_at    REAL,                      -- NULL = définitif
    unblocked_at  REAL,
    unblocked_by  TEXT
);
CREATE INDEX IF NOT EXISTS idx_blocks_active ON blocks(ip, unblocked_at);

-- Explications de l'IA, gardées pour ne payer chaque appel à Groq qu'une fois
CREATE TABLE IF NOT EXISTS explanations (
    alert_id    INTEGER PRIMARY KEY REFERENCES alerts(id),
    text        TEXT    NOT NULL,
    model       TEXT    NOT NULL,
    created_at  REAL    NOT NULL
);
"""


class Store:
    def __init__(self, path: str = "pilotsec.db") -> None:
        self.path = path
        self._lock = threading.Lock()
        # check_same_thread=False : la capture, la boucle principale et Flask
        # partagent la connexion ; le verrou sérialise les accès.
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._tx() as c:
            if path != ":memory:":
                c.execute("PRAGMA journal_mode=WAL")
            c.executescript(SCHEMA)
            # Migration d'une base de la semaine 2 (sans la colonne blockable)
            columns = {row[1] for row in c.execute("PRAGMA table_info(alerts)")}
            if "blockable" not in columns:
                c.execute("ALTER TABLE alerts ADD COLUMN blockable INTEGER NOT NULL DEFAULT 1")

    @contextmanager
    def _tx(self):
        with self._lock:
            try:
                yield self._conn
                self._conn.commit()
            except BaseException:
                self._conn.rollback()
                raise

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # --- alertes -------------------------------------------------------------

    def save_alert(self, alert: Alert) -> int:
        with self._tx() as c:
            cur = c.execute(
                "INSERT INTO alerts (ts, attack_type, src_ip, severity, description, details, blockable)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                (alert.timestamp, alert.attack_type, alert.src_ip, alert.severity.value,
                 alert.description, json.dumps(alert.details, ensure_ascii=False), int(alert.blockable)),
            )
            return cur.lastrowid

    def list_alerts(self, limit: int = 50, src_ip: str | None = None, since: float | None = None,
                    severities: list[str] | None = None) -> list[dict]:
        limit = max(1, min(int(limit), 1000))
        conditions, params = [], []
        if src_ip:
            conditions.append("src_ip = ?")
            params.append(src_ip)
        if since is not None:
            conditions.append("ts >= ?")
            params.append(since)
        if severities:
            conditions.append(f"severity IN ({', '.join('?' * len(severities))})")
            params.extend(severities)
        query = "SELECT * FROM alerts"
        if conditions:
            query += " WHERE " + " AND ".join(conditions)
        query += " ORDER BY ts DESC, id DESC LIMIT ?"
        params.append(limit)
        with self._tx() as c:
            rows = c.execute(query, params).fetchall()
        return [_alert_row(r) for r in rows]

    def get_alert(self, alert_id: int) -> dict | None:
        with self._tx() as c:
            row = c.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        return _alert_row(row) if row else None

    def get_explanation(self, alert_id: int) -> dict | None:
        with self._tx() as c:
            row = c.execute("SELECT * FROM explanations WHERE alert_id = ?", (alert_id,)).fetchone()
        return dict(row) if row else None

    def save_explanation(self, alert_id: int, text: str, model: str) -> None:
        with self._tx() as c:
            c.execute("INSERT OR REPLACE INTO explanations (alert_id, text, model, created_at) VALUES (?, ?, ?, ?)",
                      (alert_id, text, model, time.time()))

    def alerts_since(self, since: float, src_ip: str | None = None) -> list[dict]:
        query, params = "SELECT * FROM alerts WHERE ts >= ?", [since]
        if src_ip:
            query += " AND src_ip = ?"
            params.append(src_ip)
        with self._tx() as c:
            rows = c.execute(query + " ORDER BY ts", params).fetchall()
        return [_alert_row(r) for r in rows]

    def hourly_counts(self, since: float) -> list[dict]:
        """Nombre d'alertes par heure et par type, pour le graphique."""
        with self._tx() as c:
            rows = c.execute(
                "SELECT CAST(ts / 3600 AS INTEGER) * 3600 AS hour, attack_type, COUNT(*) AS n"
                " FROM alerts WHERE ts >= ? GROUP BY hour, attack_type ORDER BY hour",
                (since,)).fetchall()
        return [dict(r) for r in rows]

    def stats(self, since: float | None = None) -> dict:
        since = since if since is not None else 0.0
        with self._tx() as c:
            total = c.execute("SELECT COUNT(*) FROM alerts WHERE ts >= ?", (since,)).fetchone()[0]
            by_type = c.execute(
                "SELECT attack_type, COUNT(*) n FROM alerts WHERE ts >= ? GROUP BY attack_type ORDER BY n DESC",
                (since,)).fetchall()
            by_sev = c.execute(
                "SELECT severity, COUNT(*) n FROM alerts WHERE ts >= ? GROUP BY severity", (since,)).fetchall()
            top = c.execute(
                "SELECT src_ip, COUNT(*) n FROM alerts WHERE ts >= ? GROUP BY src_ip ORDER BY n DESC LIMIT 10",
                (since,)).fetchall()
            active = c.execute(
                "SELECT COUNT(*) FROM blocks WHERE unblocked_at IS NULL").fetchone()[0]
        return {
            "total_alerts": total,
            "by_type": {r["attack_type"]: r["n"] for r in by_type},
            "by_severity": {r["severity"]: r["n"] for r in by_sev},
            "top_attackers": [{"ip": r["src_ip"], "count": r["n"]} for r in top],
            "active_blocks": active,
        }

    # --- blocages ------------------------------------------------------------

    def add_block(self, ip: str, reason: str, source: str, expires_at: float | None,
                  now: float | None = None) -> int:
        with self._tx() as c:
            cur = c.execute(
                "INSERT INTO blocks (ip, reason, source, blocked_at, expires_at) VALUES (?, ?, ?, ?, ?)",
                (ip, reason, source, now if now is not None else time.time(), expires_at),
            )
            return cur.lastrowid

    def active_blocks(self) -> list[dict]:
        with self._tx() as c:
            rows = c.execute(
                "SELECT * FROM blocks WHERE unblocked_at IS NULL ORDER BY blocked_at DESC").fetchall()
        return [dict(r) for r in rows]

    def get_active_block(self, ip: str) -> dict | None:
        with self._tx() as c:
            row = c.execute(
                "SELECT * FROM blocks WHERE ip = ? AND unblocked_at IS NULL", (ip,)).fetchone()
        return dict(row) if row else None

    def expired_blocks(self, now: float) -> list[dict]:
        with self._tx() as c:
            rows = c.execute(
                "SELECT * FROM blocks WHERE unblocked_at IS NULL AND expires_at IS NOT NULL AND expires_at <= ?",
                (now,)).fetchall()
        return [dict(r) for r in rows]

    def mark_unblocked(self, ip: str, by: str, now: float | None = None) -> bool:
        with self._tx() as c:
            cur = c.execute(
                "UPDATE blocks SET unblocked_at = ?, unblocked_by = ? WHERE ip = ? AND unblocked_at IS NULL",
                (now if now is not None else time.time(), by, ip),
            )
            return cur.rowcount > 0

    def set_block_expiry(self, ip: str, expires_at: float | None, reason: str) -> None:
        with self._tx() as c:
            c.execute("UPDATE blocks SET expires_at = ?, reason = ? WHERE ip = ? AND unblocked_at IS NULL",
                      (expires_at, reason, ip))

    def blocks_since(self, since: float) -> list[dict]:
        with self._tx() as c:
            rows = c.execute("SELECT * FROM blocks WHERE blocked_at >= ? ORDER BY blocked_at DESC",
                             (since,)).fetchall()
        return [dict(r) for r in rows]

    def block_history(self, limit: int = 50) -> list[dict]:
        with self._tx() as c:
            rows = c.execute("SELECT * FROM blocks ORDER BY blocked_at DESC, id DESC LIMIT ?",
                             (max(1, min(int(limit), 1000)),)).fetchall()
        return [dict(r) for r in rows]


def _alert_row(row: sqlite3.Row) -> dict:
    data = dict(row)
    data["details"] = json.loads(data["details"])
    data["blockable"] = bool(data["blockable"])
    return data
