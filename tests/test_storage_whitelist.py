import pytest

from pilotsec.models import Alert, Severity
from pilotsec.storage import Store
from pilotsec.whitelist import Whitelist, normalize_ip


def alert(t, ip="10.0.0.1", kind="scan_de_ports", sev=Severity.MEDIUM, details=None):
    return Alert(t, kind, ip, sev, f"{kind} depuis {ip}", details or {})


# --- liste blanche -------------------------------------------------------------

def test_whitelist_exact_ip_and_cidr():
    wl = Whitelist(["10.0.0.5", "192.168.1.0/24", "2001:db8::/32"])
    assert "10.0.0.5" in wl
    assert "192.168.1.200" in wl
    assert "2001:db8::1" in wl
    assert "10.0.0.6" not in wl
    assert "192.168.2.1" not in wl


def test_whitelist_default_covers_localhost():
    wl = Whitelist()
    assert "127.0.0.1" in wl and "127.1.2.3" in wl and "::1" in wl


def test_whitelist_ignores_garbage_and_rejects_invalid_entries():
    assert "pas-une-ip" not in Whitelist()
    with pytest.raises(ValueError):
        Whitelist(["999.1.1.1"])


def test_normalize_ip():
    assert normalize_ip(" 2001:DB8:0::1 ") == "2001:db8::1"
    with pytest.raises(ValueError):
        normalize_ip("1.2.3.4; rm -rf /")


# --- base de données -----------------------------------------------------------

@pytest.fixture
def store(tmp_path):
    s = Store(str(tmp_path / "test.db"))
    yield s
    s.close()


def test_save_and_list_alerts_newest_first(store):
    store.save_alert(alert(1, details={"ports_sample": [22, 80]}))
    store.save_alert(alert(2, ip="10.0.0.2"))
    rows = store.list_alerts()
    assert [r["src_ip"] for r in rows] == ["10.0.0.2", "10.0.0.1"]
    assert rows[1]["details"] == {"ports_sample": [22, 80]}
    assert rows[1]["severity"] == "moyenne"
    assert store.list_alerts(src_ip="10.0.0.1")[0]["ts"] == 1


def test_list_limit_is_clamped(store):
    for i in range(5):
        store.save_alert(alert(i))
    assert len(store.list_alerts(limit=2)) == 2
    assert len(store.list_alerts(limit=-10)) == 1


def test_stats(store):
    store.save_alert(alert(1, ip="10.0.0.1"))
    store.save_alert(alert(2, ip="10.0.0.1", kind="force_brute", sev=Severity.HIGH))
    store.save_alert(alert(3, ip="10.0.0.2"))
    store.add_block("10.0.0.1", "test", "auto", None)
    s = store.stats()
    assert s["total_alerts"] == 3
    assert s["by_type"] == {"scan_de_ports": 2, "force_brute": 1}
    assert s["by_severity"] == {"moyenne": 2, "haute": 1}
    assert s["top_attackers"][0] == {"ip": "10.0.0.1", "count": 2}
    assert s["active_blocks"] == 1


def test_block_lifecycle(store):
    store.add_block("10.0.0.1", "scan", "auto", expires_at=100, now=0)
    assert store.get_active_block("10.0.0.1")["reason"] == "scan"
    assert store.expired_blocks(now=50) == []
    assert [b["ip"] for b in store.expired_blocks(now=100)] == ["10.0.0.1"]
    assert store.mark_unblocked("10.0.0.1", "expiration", now=100)
    assert store.get_active_block("10.0.0.1") is None
    assert not store.mark_unblocked("10.0.0.1", "admin")
    assert store.block_history()[0]["unblocked_by"] == "expiration"


def test_data_survives_restart(tmp_path):
    path = str(tmp_path / "p.db")
    s = Store(path)
    s.save_alert(alert(1))
    s.add_block("10.0.0.1", "scan", "auto", None)
    s.close()
    s2 = Store(path)
    assert len(s2.list_alerts()) == 1
    assert s2.get_active_block("10.0.0.1") is not None
    s2.close()


def test_sql_injection_in_ip_filter_is_harmless(store):
    store.save_alert(alert(1))
    assert store.list_alerts(src_ip="' OR '1'='1") == []
    assert len(store.list_alerts()) == 1


def test_migration_from_week2_database(tmp_path):
    import sqlite3

    path = str(tmp_path / "old.db")
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE alerts (id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, "
                 "attack_type TEXT NOT NULL, src_ip TEXT NOT NULL, severity TEXT NOT NULL, "
                 "description TEXT NOT NULL, details TEXT NOT NULL DEFAULT '{}')")
    conn.execute("INSERT INTO alerts (ts, attack_type, src_ip, severity, description) "
                 "VALUES (1, 'scan_de_ports', '10.0.0.1', 'moyenne', 'ancien')")
    conn.commit()
    conn.close()

    s = Store(path)
    assert s.list_alerts()[0]["blockable"] is True
    s.save_alert(Alert(2, "usurpation_arp", "10.0.0.254", Severity.HIGH, "arp", blockable=False))
    assert s.list_alerts()[0]["blockable"] is False
    s.close()


def test_alerts_since_and_hourly(store):
    store.save_alert(alert(3600 * 10 + 5))
    store.save_alert(alert(3600 * 10 + 50, kind="force_brute"))
    store.save_alert(alert(3600 * 11 + 1))
    store.save_alert(alert(3600 * 11 + 2, ip="10.0.0.2"))
    assert len(store.alerts_since(3600 * 11)) == 2
    assert [a["ts"] for a in store.alerts_since(0, src_ip="10.0.0.1")] == [36005, 36050, 39601]
    assert store.hourly_counts(0) == [
        {"hour": 36000, "attack_type": "force_brute", "n": 1},
        {"hour": 36000, "attack_type": "scan_de_ports", "n": 1},
        {"hour": 39600, "attack_type": "scan_de_ports", "n": 2},
    ]
