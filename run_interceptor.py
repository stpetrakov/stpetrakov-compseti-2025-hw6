import os
import sys

from dns_poet import DNSPoet
from trace_emulator import TraceRouteEmulator
from bridge import PacketBridge


def make_handlers():
    dns_engine = DNSPoet()
    trace_engine = TraceRouteEmulator()

    def dns_handler(pkt):
        return dns_engine.maybe_build_response(pkt)

    def trace_handler(pkt):
        return trace_engine.maybe_build_response(pkt)

    return [dns_handler, trace_handler]


def main(argv=None):
    if argv is None:
        argv = sys.argv

    if len(argv) != 3:
        print(f"Usage: {argv[0]} <iface-left> <iface-right>")
        sys.exit(1)

    if os.geteuid() != 0:
        print("This program must be run as root (raw sockets are required).")
        sys.exit(1)

    left, right = argv[1], argv[2]
    handlers = make_handlers()
    bridge = PacketBridge(left, right, handlers)
    print(f"[+] Starting song bridge between {left} <-> {right}")
    bridge.run_forever()


if __name__ == "__main__":
    main()
