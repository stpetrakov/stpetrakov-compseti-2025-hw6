TRIGGER_DOMAIN = "rerand0m.ru"

SONG_ZONE = "song.route"

BASE_PREFIX = "10.77.0"

FIRST_HOP = 50

SONG_LINES = [
    "traceroute begins here",
    "ttl slowly counts down",
    "routers wave in passing",
    "packets hum a quiet song",
    "subnets drift like islands",
    "switches blink in the dark",
    "icmp whispers from afar",
    "dns weaves names from bits",
    "somewhere waits the final host",
    "signed the mysterious horse",
]


def line_to_hostname(line: str) -> str:
    return ".".join(line.strip().lower().split())


SONG_HOSTNAMES = [line_to_hostname(l) for l in SONG_LINES]


def hop_ip(index: int) -> str:
    return f"{BASE_PREFIX}.{FIRST_HOP + index}"


def is_song_ip(ip: str) -> bool:
    if not ip.startswith(BASE_PREFIX + "."):
        return False
    try:
        last_octet = int(ip.split(".")[-1])
    except ValueError:
        return False
    max_host = FIRST_HOP + len(SONG_HOSTNAMES) - 1
    return FIRST_HOP <= last_octet <= max_host
