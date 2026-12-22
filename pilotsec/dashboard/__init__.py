"""Tableau de bord web (Flask) : alertes, statistiques, blocage et déblocage des IP."""
from __future__ import annotations

import functools
import hmac
import secrets
import threading
import time
from collections.abc import Callable

from datetime import datetime

from flask import Flask, Response, abort, jsonify, redirect, render_template, request, session, url_for

from pilotsec.ai import AIError
from pilotsec.blocker import Blocker, BlockError
from pilotsec.risk import LOOKBACK_SECONDS, compute_scores, level_name
from pilotsec.storage import Store

MAX_LOGIN_FAILURES = 5
LOCKOUT_SECONDS = 300
MAX_AI_CALLS_PER_MINUTE = 20  # limite le coût et l'abus de l'API Groq


class LoginLimiter:
    """Bloque les essais de mot de passe après 5 échecs (protection contre la force brute)."""

    def __init__(self, clock: Callable[[], float] = time.time) -> None:
        self.clock = clock
        self._failures: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def is_locked(self, client: str) -> bool:
        with self._lock:
            recent = [t for t in self._failures.get(client, []) if self.clock() - t < LOCKOUT_SECONDS]
            self._failures[client] = recent
            return len(recent) >= MAX_LOGIN_FAILURES

    def failure(self, client: str) -> None:
        with self._lock:
            self._failures.setdefault(client, []).append(self.clock())

    def success(self, client: str) -> None:
        with self._lock:
            self._failures.pop(client, None)


def create_app(
    store: Store,
    password: str,
    blocker: Blocker | None = None,
    secret_key: str | None = None,
    clock: Callable[[], float] = time.time,
    explainer=None,
) -> Flask:
    if not password:
        raise ValueError("un mot de passe administrateur est obligatoire")

    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=secret_key or secrets.token_hex(32),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        MAX_CONTENT_LENGTH=16 * 1024,
    )
    limiter = LoginLimiter(clock)
    ai_calls: list[float] = []
    ai_lock = threading.Lock()
    mode = "ips" if blocker is not None else "ids"

    @app.after_request
    def security_headers(resp):
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; form-action 'self'"
        )
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    def login_required(view):
        @functools.wraps(view)
        def wrapper(*args, **kwargs):
            if not session.get("auth"):
                if request.path.startswith("/api/"):
                    return jsonify(error="non connecté"), 401
                return redirect(url_for("login"))
            if request.method not in ("GET", "HEAD"):
                sent = request.headers.get("X-CSRF-Token") or request.form.get("csrf", "")
                if not hmac.compare_digest(sent, session.get("csrf", "")):
                    abort(403)
            return view(*args, **kwargs)
        return wrapper

    @app.route("/login", methods=["GET", "POST"])
    def login():
        error = None
        if request.method == "POST":
            client = request.remote_addr or "?"
            if limiter.is_locked(client):
                error = "Trop d'essais. Réessayez dans quelques minutes."
            elif hmac.compare_digest(request.form.get("password", "").encode(), password.encode()):
                limiter.success(client)
                session.clear()
                session["auth"] = True
                session["csrf"] = secrets.token_urlsafe(32)
                return redirect(url_for("index"))
            else:
                limiter.failure(client)
                error = "Mot de passe incorrect."
        return render_template("login.html", error=error), (401 if error else 200)

    @app.post("/logout")
    @login_required
    def logout():
        session.clear()
        return redirect(url_for("login"))

    @app.get("/")
    @login_required
    def index():
        return render_template("index.html", csrf=session["csrf"], mode=mode)

    @app.get("/api/summary")
    @login_required
    def summary():
        now = clock()
        since = now - LOOKBACK_SECONDS
        blocked = {b["ip"] for b in store.active_blocks()}
        scores = compute_scores(store.alerts_since(since), now)
        risk = [
            {"ip": ip, "score": round(score, 1), "level": level_name(score), "blocked": ip in blocked}
            for ip, score in sorted(scores.items(), key=lambda kv: kv[1], reverse=True)[:10]
            if score >= 1
        ]
        try:
            limit = int(request.args.get("limit", 50))
        except ValueError:
            limit = 50
        return jsonify(
            mode=mode,
            now=now,
            stats=store.stats(),
            alerts=store.list_alerts(limit=limit),
            blocks=store.active_blocks(),
            risk=risk,
            hourly=store.hourly_counts(since),
            ai_enabled=explainer is not None,
        )

    @app.post("/api/alerts/<int:alert_id>/explain")
    @login_required
    def explain(alert_id):
        alert = store.get_alert(alert_id)
        if alert is None:
            return jsonify(error="alerte introuvable"), 404
        cached = store.get_explanation(alert_id)
        if cached:
            return jsonify(text=cached["text"], model=cached["model"], cached=True)
        if explainer is None:
            return jsonify(error="IA désactivée : définissez GROQ_API_KEY puis relancez PilotSec"), 409
        with ai_lock:
            now = time.monotonic()
            ai_calls[:] = [t for t in ai_calls if now - t < 60]
            if len(ai_calls) >= MAX_AI_CALLS_PER_MINUTE:
                return jsonify(error="trop de demandes d'explication : réessayez dans une minute"), 429
            ai_calls.append(now)
        try:
            text = explainer.explain(alert)
        except AIError as exc:
            return jsonify(error=str(exc)), 502
        store.save_explanation(alert_id, text, explainer.model)
        return jsonify(text=text, model=explainer.model, cached=False)

    @app.get("/api/report.pdf")
    @login_required
    def report():
        from pilotsec.report import build_report

        try:
            days = float(request.args.get("days", 7))
        except ValueError:
            days = 7
        days = min(max(days, 1), 90)
        now = clock()
        pdf = build_report(store, days=days, now=now)
        name = f"pilotsec-rapport-{datetime.fromtimestamp(now):%Y%m%d}-{days:g}j.pdf"
        return Response(pdf, mimetype="application/pdf",
                        headers={"Content-Disposition": f'attachment; filename="{name}"'})

    @app.post("/api/blocks")
    @login_required
    def add_block():
        if blocker is None:
            return jsonify(error="mode IDS : le blocage est désactivé"), 409
        data = request.get_json(silent=True) or {}
        try:
            minutes = float(data.get("minutes", 60))
        except (TypeError, ValueError):
            return jsonify(error="durée invalide"), 400
        if minutes < 0 or minutes > 60 * 24 * 365:
            return jsonify(error="durée invalide"), 400
        reason = str(data.get("reason") or "Blocage manuel")[:200]
        try:
            block = blocker.block(str(data.get("ip", "")), reason=reason,
                                  duration=None if minutes == 0 else minutes * 60, source="manuel")
        except BlockError as exc:
            return jsonify(error=str(exc)), 400
        return jsonify(block), 201

    @app.delete("/api/blocks/<path:ip>")
    @login_required
    def remove_block(ip):
        if blocker is None:
            return jsonify(error="mode IDS : le blocage est désactivé"), 409
        if not blocker.unblock(ip, by="admin"):
            return jsonify(error="cette IP n'est pas bloquée"), 404
        return jsonify(ok=True)

    return app


def serve_in_background(app: Flask, host: str, port: int):
    """Lance le serveur web dans un thread ; renvoie le serveur (appeler .shutdown())."""
    from werkzeug.serving import make_server

    server = make_server(host, port, app, threaded=True)
    threading.Thread(target=server.serve_forever, daemon=True, name="dashboard").start()
    return server
