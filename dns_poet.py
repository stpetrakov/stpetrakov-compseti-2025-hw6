from scapy.layers.l2 import Ether  # type: ignore
from scapy.layers.inet import IP, UDP  # type: ignore
from scapy.layers.dns import DNS, DNSQR, DNSRR  # type: ignore

from config import (
    TRIGGER_DOMAIN,
    SONG_ZONE,
    SONG_HOSTNAMES,
    hop_ip,
)


class DNSPoet:
    def __init__(self) -> None:
        self._name_to_index = {
            f"{hostname}.{SONG_ZONE}": idx
            for idx, hostname in enumerate(SONG_HOSTNAMES)
        }
        self.song_hop_count = len(SONG_HOSTNAMES)

    def _normalize_qname(self, raw_name: bytes) -> str:
        name = raw_name.decode(errors="ignore").rstrip(".")
        return name.lower()

    def _resolve_song_index(self, qname: str):
        if qname in self._name_to_index:
            return self._name_to_index[qname]

        if qname.endswith(TRIGGER_DOMAIN):
            return self.song_hop_count - 1

        if qname == SONG_ZONE:
            return self.song_hop_count - 1

        return None

    def maybe_build_response(self, packet):
        if not packet.haslayer(DNS) or not packet.haslayer(DNSQR):
            return None

        dns_layer = packet[DNS]
        if dns_layer.qr != 0:
            return None

        qname_raw = packet[DNSQR].qname
        qname = self._normalize_qname(qname_raw)
        hop_index = self._resolve_song_index(qname)
        if hop_index is None:
            return None

        answer_ip = hop_ip(hop_index)

        ether = packet[Ether]
        ip = packet[IP]
        udp = packet[UDP]

        response = (
            Ether(src=ether.dst, dst=ether.src)
            / IP(src=ip.dst, dst=ip.src)
            / UDP(sport=udp.dport, dport=udp.sport)
            / DNS(
                id=dns_layer.id,
                qr=1,
                aa=1,
                rd=dns_layer.rd,
                ra=0,
                qd=dns_layer.qd,
                an=DNSRR(rrname=qname_raw, ttl=60, rdata=answer_ip),
            )
        )
        return response
