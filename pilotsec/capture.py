"""Capture réseau avec Scapy et conversion des paquets en PacketInfo."""
from __future__ import annotations

from collections.abc import Callable, Iterator

from pilotsec.models import ArpInfo, PacketInfo


def _load_scapy_layers() -> None:
    """Enregistre les couches Ethernet / IP / IPv6 auprès de Scapy.

    Sans cela, PcapReader et la capture renvoient des paquets « Raw » non décodés.
    """
    import scapy.layers.inet  # noqa: F401
    import scapy.layers.inet6  # noqa: F401
    import scapy.layers.l2  # noqa: F401  (Ethernet, Linux cooked capture)


MAX_PAYLOAD = 4096  # on n'inspecte que le début des données


def packet_to_info(pkt) -> PacketInfo | ArpInfo | None:
    """Convertit un paquet Scapy en PacketInfo / ArpInfo (None si ni IP ni ARP)."""
    from scapy.layers.inet import ICMP, IP, TCP, UDP
    from scapy.layers.inet6 import IPv6
    from scapy.layers.l2 import ARP

    if ARP in pkt:
        arp = pkt[ARP]
        return ArpInfo(float(pkt.time), str(arp.psrc), str(arp.hwsrc).lower(), int(arp.op) == 2)

    if IP in pkt:
        ip = pkt[IP]
    elif IPv6 in pkt:
        ip = pkt[IPv6]
    else:
        return None

    timestamp = float(pkt.time)
    if TCP in pkt:
        tcp = pkt[TCP]
        payload = bytes(tcp.payload)[:MAX_PAYLOAD]
        return PacketInfo(timestamp, ip.src, ip.dst, "TCP", int(tcp.sport), int(tcp.dport),
                          str(tcp.flags), payload=payload)
    if UDP in pkt:
        udp = pkt[UDP]
        return PacketInfo(timestamp, ip.src, ip.dst, "UDP", int(udp.sport), int(udp.dport))
    if ICMP in pkt:
        return PacketInfo(timestamp, ip.src, ip.dst, "ICMP", icmp_type=int(pkt[ICMP].type))
    if getattr(ip, "nh", None) == 58:  # ICMPv6 : le type est le premier octet
        raw = bytes(ip.payload)
        return PacketInfo(timestamp, ip.src, ip.dst, "ICMP", icmp_type=raw[0] if raw else None)
    return PacketInfo(timestamp, ip.src, ip.dst, "AUTRE")


def read_pcap(path: str) -> Iterator[PacketInfo | ArpInfo]:
    """Relit un fichier .pcap (démo ou tests sans droits root)."""
    from scapy.utils import PcapReader

    _load_scapy_layers()
    with PcapReader(path) as reader:
        for pkt in reader:
            info = packet_to_info(pkt)
            if info is not None:
                yield info


def start_live_capture(
    callback: Callable[[PacketInfo | ArpInfo], None],
    iface: str | None = None,
    bpf_filter: str = "ip or ip6 or arp",
):
    """Démarre la capture en arrière-plan ; renvoie le sniffer (appeler .stop() pour arrêter).

    Nécessite les droits root (ou la capacité CAP_NET_RAW).
    """
    from scapy.sendrecv import AsyncSniffer

    _load_scapy_layers()

    def on_packet(pkt) -> None:
        info = packet_to_info(pkt)
        if info is not None:
            callback(info)

    sniffer = AsyncSniffer(iface=iface, filter=bpf_filter, prn=on_packet, store=False)
    sniffer.start()
    return sniffer
