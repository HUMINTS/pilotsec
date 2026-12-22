import os
from datetime import datetime, timezone

import pytest

from pilotsec.authlog import LogFollower, parse_auth_line


def test_failed_password_syslog_format():
    ev = parse_auth_line(
        "Dec 15 10:00:01 srv sshd[123]: Failed password for root from 10.0.0.5 port 4242 ssh2",
        year=2026,
    )
    assert ev is not None
    assert (ev.src_ip, ev.username, ev.service, ev.success) == ("10.0.0.5", "root", "ssh", False)
    assert ev.timestamp == datetime(2026, 12, 15, 10, 0, 1).timestamp()


def test_failed_password_invalid_user():
    ev = parse_auth_line(
        "Dec  5 09:01:02 srv sshd[9]: Failed password for invalid user bob from 10.0.0.5 port 1 ssh2",
        year=2026,
    )
    assert ev.username == "bob"
    assert ev.success is False


def test_accepted_iso_format_ubuntu_24():
    ev = parse_auth_line(
        "2026-12-15T10:00:01.123456+00:00 srv sshd[42]: Accepted password for alice from 10.0.0.7 port 22 ssh2"
    )
    assert ev.success is True
    assert ev.username == "alice"
    assert ev.timestamp == pytest.approx(
        datetime(2026, 12, 15, 10, 0, 1, 123456, tzinfo=timezone.utc).timestamp()
    )


def test_accepted_publickey_and_sshd_session():
    ev = parse_auth_line(
        "2026-12-15T10:00:01+01:00 srv sshd-session[42]: Accepted publickey for alice from 10.0.0.7 port 22 ssh2: ED25519 SHA256:x"
    )
    assert ev is not None and ev.success


def test_ipv6_address():
    ev = parse_auth_line(
        "Dec 15 10:00:01 srv sshd[1]: Failed password for root from 2001:db8::1 port 22 ssh2", year=2026
    )
    assert ev.src_ip == "2001:db8::1"


@pytest.mark.parametrize(
    "line",
    [
        "",
        "Dec 15 10:00:01 srv sshd[1]: Invalid user bob from 10.0.0.5 port 22",
        "Dec 15 10:00:01 srv sshd[1]: Connection closed by 10.0.0.5 port 22 [preauth]",
        "Dec 15 10:00:01 srv CRON[1]: pam_unix(cron:session): session opened for user root",
        # Une ligne qui ne vient pas de sshd
        "Dec 15 10:00:01 srv sudo[1]: Failed password for root from 1.2.3.4 port 22 ssh2",
    ],
)
def test_unrelated_lines_ignored(line):
    assert parse_auth_line(line, year=2026) is None


# --- LogFollower -------------------------------------------------------------

def write(path, text, mode="a"):
    with open(path, mode, encoding="utf-8") as f:
        f.write(text)


def test_follower_starts_at_end_by_default(tmp_path):
    log = tmp_path / "auth.log"
    write(log, "ancienne ligne\n")
    follower = LogFollower(str(log))
    assert follower.read_new_lines() == []
    write(log, "nouvelle 1\nnouvelle 2\n")
    assert follower.read_new_lines() == ["nouvelle 1", "nouvelle 2"]
    assert follower.read_new_lines() == []


def test_follower_from_start(tmp_path):
    log = tmp_path / "auth.log"
    write(log, "a\nb\n")
    assert LogFollower(str(log), from_start=True).read_new_lines() == ["a", "b"]


def test_follower_waits_for_complete_line(tmp_path):
    log = tmp_path / "auth.log"
    write(log, "")
    follower = LogFollower(str(log))
    write(log, "début de lig")
    assert follower.read_new_lines() == []
    write(log, "ne\n")
    assert follower.read_new_lines() == ["début de ligne"]


def test_follower_handles_rotation(tmp_path):
    log = tmp_path / "auth.log"
    write(log, "")
    follower = LogFollower(str(log))
    write(log, "avant rotation\n")
    os.rename(log, tmp_path / "auth.log.1")
    write(log, "après rotation\n", mode="w")
    assert follower.read_new_lines() == ["avant rotation", "après rotation"]


def test_follower_handles_truncation(tmp_path):
    log = tmp_path / "auth.log"
    write(log, "")
    follower = LogFollower(str(log))
    write(log, "ligne longue numéro un\n")
    assert follower.read_new_lines() == ["ligne longue numéro un"]
    write(log, "court\n", mode="w")
    assert follower.read_new_lines() == ["court"]


def test_follower_missing_file_then_created(tmp_path):
    log = tmp_path / "auth.log"
    follower = LogFollower(str(log))
    assert follower.read_new_lines() == []
    write(log, "créé\n")
    assert follower.read_new_lines() == ["créé"]
