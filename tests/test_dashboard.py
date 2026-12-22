import pytest

from pilotsec.blocker import Blocker, MemoryBackend
from pilotsec.dashboard import MAX_LOGIN_FAILURES, create_app
from pilotsec.models import Alert, Severity
from pilotsec.storage import Store

PASSWORD = "mot-de-passe-test"


@pytest.fixture
def store():
    s = Store(":memory:")
    yield s
    s.close()


@pytest.fixture
def backend():
    return MemoryBackend()


@pytest.fixture
def app(store, backend):
    blocker = Blocker(backend, store, protected_ips=["192.168.56.20"])
    blocker.start()
    return create_app(store, password=PASSWORD, blocker=blocker, secret_key="test")


@pytest.fixture
def client(app):
    return app.test_client()


def login(client, password=PASSWORD):
    return client.post("/login", data={"password": password})


def csrf(client):
    with client.session_transaction() as sess:
        return sess["csrf"]


def test_password_is_mandatory(store):
    with pytest.raises(ValueError):
        create_app(store, password="")


def test_pages_require_login(client):
    assert client.get("/").status_code == 302
    assert client.get("/api/summary").status_code == 401
    assert client.post("/api/blocks", json={"ip": "1.2.3.4"}).status_code == 401


def test_wrong_password(client):
    resp = login(client, "faux")
    assert resp.status_code == 401
    assert "incorrect" in resp.get_data(as_text=True)


def test_login_lockout_after_failures(client):
    for _ in range(MAX_LOGIN_FAILURES):
        login(client, "faux")
    resp = login(client)  # même le bon mot de passe est refusé pendant le blocage
    assert resp.status_code == 401
    assert "Trop d&#39;essais" in resp.get_data(as_text=True)


def test_login_and_dashboard(client):
    assert login(client).status_code == 302
    page = client.get("/")
    assert page.status_code == 200
    html = page.get_data(as_text=True)
    assert "PilotSec" in html and csrf(client) in html
    assert "default-src 'self'" in page.headers["Content-Security-Policy"]


def test_summary(client, store):
    store.save_alert(Alert(1, "scan_de_ports", "192.168.56.10", Severity.MEDIUM, "scan"))
    login(client)
    data = client.get("/api/summary").get_json()
    assert data["mode"] == "ips"
    assert data["stats"]["total_alerts"] == 1
    assert data["alerts"][0]["src_ip"] == "192.168.56.10"
    assert data["blocks"] == []
    assert data["alerts"][0]["blockable"] is True


def test_attacker_controlled_text_returned_as_json_not_html(client, store):
    evil = "<img src=x onerror=alert(1)>"
    store.save_alert(Alert(1, "force_brute", "192.168.56.10", Severity.HIGH, "x", {"usernames": [evil]}))
    login(client)
    resp = client.get("/api/summary")
    assert resp.mimetype == "application/json"
    assert resp.get_json()["alerts"][0]["details"]["usernames"] == [evil]
    assert evil not in client.get("/").get_data(as_text=True)


def test_manual_block_requires_csrf(client, backend):
    login(client)
    resp = client.post("/api/blocks", json={"ip": "192.168.56.10", "minutes": 10})
    assert resp.status_code == 403
    assert backend.blocked == set()


def test_manual_block_and_unblock(client, backend, store):
    login(client)
    headers = {"X-CSRF-Token": csrf(client)}
    resp = client.post("/api/blocks", json={"ip": "192.168.56.10", "minutes": 10}, headers=headers)
    assert resp.status_code == 201
    assert resp.get_json()["source"] == "manuel"
    assert backend.blocked == {"192.168.56.10"}

    assert client.delete("/api/blocks/192.168.56.10", headers=headers).status_code == 200
    assert backend.blocked == set()
    assert client.delete("/api/blocks/192.168.56.10", headers=headers).status_code == 404


def test_permanent_manual_block(client, store):
    login(client)
    client.post("/api/blocks", json={"ip": "192.168.56.10", "minutes": 0},
                headers={"X-CSRF-Token": csrf(client)})
    assert store.get_active_block("192.168.56.10")["expires_at"] is None


@pytest.mark.parametrize("body", [
    {"ip": "pas une ip"},
    {"ip": "192.168.56.20"},            # la machine elle-même
    {"ip": "127.0.0.1"},
    {"ip": "192.168.56.10", "minutes": -5},
    {"ip": "192.168.56.10", "minutes": "abc"},
])
def test_manual_block_rejects_bad_input(client, backend, body):
    login(client)
    resp = client.post("/api/blocks", json=body, headers={"X-CSRF-Token": csrf(client)})
    assert resp.status_code == 400
    assert "error" in resp.get_json()
    assert backend.blocked == set()


def test_ids_mode_disables_blocking(store):
    client = create_app(store, password=PASSWORD, secret_key="t").test_client()
    login(client)
    assert client.get("/api/summary").get_json()["mode"] == "ids"
    resp = client.post("/api/blocks", json={"ip": "192.168.56.10"}, headers={"X-CSRF-Token": csrf(client)})
    assert resp.status_code == 409


def test_logout(client):
    login(client)
    client.post("/logout", data={"csrf": csrf(client)})
    assert client.get("/api/summary").status_code == 401


def test_static_files_served(client):
    assert client.get("/static/app.js").status_code == 200
    assert client.get("/static/style.css").status_code == 200


def test_summary_risk_and_hourly(store):
    now = 1_000_000.0
    app = create_app(store, password=PASSWORD, secret_key="t", clock=lambda: now)
    client = app.test_client()
    store.save_alert(Alert(now, "force_brute", "192.168.56.10", Severity.HIGH, "bf"))
    store.save_alert(Alert(now, "scan_de_ports", "192.168.56.10", Severity.MEDIUM, "scan"))
    store.save_alert(Alert(now - 5, "scan_de_ports", "192.168.56.11", Severity.MEDIUM, "scan"))
    store.save_alert(Alert(now - 5, "usurpation_arp", "192.168.56.1", Severity.HIGH, "arp", blockable=False))
    store.save_alert(Alert(now - 3 * 86400, "force_brute", "192.168.56.99", Severity.HIGH, "vieux"))
    login(client)
    data = client.get("/api/summary").get_json()

    assert [(r["ip"], r["level"]) for r in data["risk"]] == [
        ("192.168.56.10", "blocage 1 h"),     # 40 + 20 = 60
        ("192.168.56.11", "surveillance"),
    ]
    assert sum(h["n"] for h in data["hourly"]) == 4  # l'alerte d'il y a 3 jours est exclue
    assert {h["attack_type"] for h in data["hourly"]} >= {"usurpation_arp", "force_brute"}


def test_summary_bad_limit_does_not_crash(client):
    login(client)
    assert client.get("/api/summary?limit=abc").status_code == 200


def test_chart_library_served_locally(client):
    resp = client.get("/static/chart.umd.min.js")
    assert resp.status_code == 200 and b"Chart" in resp.data


class FakeExplainer:
    model = "modele-test"

    def __init__(self, error=None):
        self.calls = 0
        self.error = error

    def explain(self, alert):
        self.calls += 1
        if self.error:
            raise self.error
        return f"Que s'est-il passé ? <script>{alert['src_ip']}</script>"


def ai_client(store, explainer):
    store.save_alert(Alert(1, "force_brute", "192.168.56.10", Severity.HIGH, "bf"))
    client = create_app(store, password=PASSWORD, secret_key="t", explainer=explainer).test_client()
    login(client)
    return client, {"X-CSRF-Token": csrf(client)}


def test_explain_alert_and_cache(store):
    explainer = FakeExplainer()
    client, headers = ai_client(store, explainer)
    assert client.get("/api/summary").get_json()["ai_enabled"] is True

    first = client.post("/api/alerts/1/explain", headers=headers).get_json()
    assert first["text"].startswith("Que s'est-il passé ?") and first["cached"] is False
    second = client.post("/api/alerts/1/explain", headers=headers).get_json()
    assert second["cached"] is True and explainer.calls == 1  # Groq appelé une seule fois


def test_explain_requires_csrf_and_existing_alert(store):
    client, headers = ai_client(store, FakeExplainer())
    assert client.post("/api/alerts/1/explain").status_code == 403
    assert client.post("/api/alerts/999/explain", headers=headers).status_code == 404


def test_explain_disabled_without_key(store):
    client, headers = ai_client(store, None)
    assert client.get("/api/summary").get_json()["ai_enabled"] is False
    resp = client.post("/api/alerts/1/explain", headers=headers)
    assert resp.status_code == 409 and "GROQ_API_KEY" in resp.get_json()["error"]


def test_explain_groq_error(store):
    from pilotsec.ai import AIError

    client, headers = ai_client(store, FakeExplainer(AIError("Groq est injoignable")))
    resp = client.post("/api/alerts/1/explain", headers=headers)
    assert resp.status_code == 502 and resp.get_json()["error"] == "Groq est injoignable"
    assert store.get_explanation(1) is None  # une erreur n'est pas mise en cache


def test_explain_rate_limited(store):
    from pilotsec.dashboard import MAX_AI_CALLS_PER_MINUTE

    client, headers = ai_client(store, FakeExplainer())
    for i in range(MAX_AI_CALLS_PER_MINUTE + 1):
        store.save_alert(Alert(2 + i, "xss", "10.0.0.1", Severity.HIGH, "x"))
    codes = [client.post(f"/api/alerts/{i}/explain", headers=headers).status_code
             for i in range(2, MAX_AI_CALLS_PER_MINUTE + 3)]
    assert codes.count(200) == MAX_AI_CALLS_PER_MINUTE and codes[-1] == 429


def test_report_download(client, store):
    store.save_alert(Alert(1, "xss", "10.0.0.1", Severity.HIGH, "x"))
    assert client.get("/api/report.pdf").status_code == 401
    login(client)
    resp = client.get("/api/report.pdf?days=1")
    assert resp.status_code == 200 and resp.mimetype == "application/pdf"
    assert resp.data.startswith(b"%PDF")
    assert "attachment" in resp.headers["Content-Disposition"]
    assert client.get("/api/report.pdf?days=abc").status_code == 200
