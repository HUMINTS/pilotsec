from pilotsec.models import AuthEvent, PacketInfo

ATTACKER = "192.168.56.10"
VICTIM = "192.168.56.20"


def syn(port: int, t: float = 0.0, src: str = ATTACKER, flags: str = "S") -> PacketInfo:
    return PacketInfo(t, src, VICTIM, "TCP", 40000, port, flags)


def fail(t: float = 0.0, src: str = ATTACKER, user: str = "root") -> AuthEvent:
    return AuthEvent(t, src, user, "ssh", success=False)


def ok(t: float = 0.0, src: str = ATTACKER, user: str = "root") -> AuthEvent:
    return AuthEvent(t, src, user, "ssh", success=True)
