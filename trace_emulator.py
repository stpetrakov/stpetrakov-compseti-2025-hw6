from scapy.layers.l2 import Ether  # type: ignore
from scapy.layers.inet import IP, ICMP  # type: ignore
from scapy.packet import Raw  # type: ignore

from config import SONG_HOSTNAMES, hop_ip, is_song_ip


class TraceRouteEmulator:

    def __init__(self) -> None:
        self.hop_count = len(SONG_HOSTNAMES)

    def _hop_ip_for_ttl(self, ttl: int) -> str:
        return hop_ip(ttl - 1)

    def maybe_build_response(self, packet):
        if not packet.haslayer(IP):
            return None

        ip_layer = packet[IP]
        dst_ip = ip_layer.dst

        if not is_song_ip(dst_ip):
            return None

        ttl = ip_layer.ttl
        if ttl <= 0:
            return None

        if ttl <= self.hop_count:
            source_ip = self._hop_ip_for_ttl(ttl)
            icmp = ICMP(type=11, code=0)
        else:
            source_ip = dst_ip
            icmp = ICMP(type=3, code=3)

        ether = packet[Ether]

        original_ip_bytes = bytes(ip_layer)[:28]

        response = (
            Ether(src=ether.dst, dst=ether.src)
            / IP(src=source_ip, dst=ip_layer.src)
            / icmp
            / Raw(original_ip_bytes)
        )
        return response
