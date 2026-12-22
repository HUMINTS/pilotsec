import subprocess

import pytest

from pilotsec.blocker import CHAIN, Blocker, BlockError, IptablesBackend, MemoryBackend
from pilotsec.storage import Store
from pilotsec.whitelist import Whitelist


class Clock:
    def __init__(self, t=1000.0):
        self.t = t

    def __call__(self):
        return self.t


@pytest.fixture
def env():
    store = Store(":memory:")
    backend = MemoryBackend()
    clock = Clock()
    blocker = Blocker(backend, store, Whitelist(["127.0.0.0/8", "10.9.9.9"]),
                      protected_ips=["192.168.56.20"], clock=clock)
    blocker.start()
    yield blocker, backend, store, clock
    store.close()


def test_block_and_unblock(env):
    blocker, backend, store, _ = env
    block = blocker.block("192.168.56.10", reason="scan", duration=600)
    assert block["expires_at"] == 1600
    assert "192.168.56.10" in backend.blocked
    assert blocker.is_blocked("192.168.56.10")

    assert blocker.unblock("192.168.56.10", by="admin")
    assert "192.168.56.10" not in backend.blocked
    assert store.block_history()[0]["unblocked_by"] == "admin"
    assert not blocker.unblock("192.168.56.10")


@pytest.mark.parametrize("ip, message", [
    ("10.9.9.9", "liste blanche"),
    ("127.0.0.1", "spéciale"),
    ("192.168.56.20", "cette machine"),
    ("0.0.0.0", "spéciale"),
    ("224.0.0.1", "spéciale"),
    ("fe80::1", "spéciale"),
    ("pas une ip", "invalide"),
    ("1.2.3.4; reboot", "invalide"),
    ("-j ACCEPT", "invalide"),
])
def test_refuses_dangerous_targets(env, ip, message):
    blocker, backend, _, _ = env
    with pytest.raises(BlockError, match=message):
        blocker.block(ip, reason="x")
    assert backend.blocked == set()


def test_double_block_refused_unless_extend(env):
    blocker, _, store, clock = env
    blocker.block("192.168.56.10", reason="scan", duration=600)
    with pytest.raises(BlockError, match="déjà"):
        blocker.block("192.168.56.10", reason="scan")

    clock.t += 100
    blocker.block("192.168.56.10", reason="compromission", duration=None, extend=True)
    block = store.get_active_block("192.168.56.10")
    assert block["expires_at"] is None and block["reason"] == "compromission"
    # Une durée plus courte ne raccourcit jamais un blocage existant
    blocker.block("192.168.56.10", reason="scan", duration=10, extend=True)
    assert store.get_active_block("192.168.56.10")["expires_at"] is None


def test_expiry(env):
    blocker, backend, _, clock = env
    blocker.block("192.168.56.10", reason="scan", duration=600)
    blocker.block("192.168.56.11", reason="définitif", duration=None)
    clock.t += 599
    assert blocker.expire() == []
    clock.t += 1
    assert blocker.expire() == ["192.168.56.10"]
    assert backend.blocked == {"192.168.56.11"}


def test_restart_reapplies_valid_blocks_only(env):
    blocker, _, store, clock = env
    blocker.block("192.168.56.10", reason="court", duration=60)
    blocker.block("192.168.56.11", reason="long", duration=3600)
    blocker.stop()

    clock.t += 120
    backend2 = MemoryBackend()
    Blocker(backend2, store, clock=clock).start()
    assert backend2.blocked == {"192.168.56.11"}
    assert store.get_active_block("192.168.56.10") is None


def test_ipv6_normalized(env):
    blocker, backend, _, _ = env
    blocker.block("2001:DB8::0:1", reason="x")
    assert backend.blocked == {"2001:db8::1"}
    assert blocker.unblock("2001:db8:0::1")


# --- commandes iptables --------------------------------------------------------

class FakeRunner:
    def __init__(self, fail_on=()):
        self.commands = []
        self.fail_on = fail_on

    def __call__(self, cmd, **kwargs):
        self.commands.append(cmd)
        failed = any(all(part in cmd for part in pattern) for pattern in self.fail_on)
        return subprocess.CompletedProcess(cmd, 1 if failed else 0, "", "erreur" if failed else "")


def test_iptables_commands_ipv4_and_ipv6():
    runner = FakeRunner()
    backend = IptablesBackend(runner)
    backend.block("192.168.56.10")
    backend.block("2001:db8::1")
    backend.unblock("192.168.56.10")
    assert runner.commands == [
        ["iptables", "-w", "-I", CHAIN, "-s", "192.168.56.10", "-j", "DROP"],
        ["ip6tables", "-w", "-I", CHAIN, "-s", "2001:db8::1", "-j", "DROP"],
        ["iptables", "-w", "-D", CHAIN, "-s", "192.168.56.10", "-j", "DROP"],
    ]


def test_setup_adds_jump_only_once():
    # « -C » réussit : le saut INPUT → PILOTSEC existe déjà
    runner = FakeRunner()
    IptablesBackend(runner).setup()
    assert not any("-I" in c and "INPUT" in c for c in runner.commands)

    # « -C » échoue : on ajoute le saut en tête de INPUT
    runner = FakeRunner(fail_on=[("-C",)])
    IptablesBackend(runner).setup()
    assert ["iptables", "-w", "-I", "INPUT", "1", "-j", CHAIN] in runner.commands
    assert ["ip6tables", "-w", "-I", "INPUT", "1", "-j", CHAIN] in runner.commands


def test_failed_block_raises():
    backend = IptablesBackend(FakeRunner(fail_on=[("-I", CHAIN)]))
    with pytest.raises(BlockError):
        backend.block("192.168.56.10")


def test_missing_ip6tables_is_tolerated():
    def runner(cmd, **kwargs):
        if cmd[0] == "ip6tables":
            raise FileNotFoundError
        return subprocess.CompletedProcess(cmd, 0, "", "")

    backend = IptablesBackend(runner)
    backend.setup()
    backend.block("2001:db8::1")  # ne plante pas, avertissement seulement
    backend.block("10.0.0.1")
