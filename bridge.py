import threading
import time
from typing import Callable, Iterable, List, Any

from scapy.sendrecv import sniff, sendp  # type: ignore


PacketHandler = Callable[[Any], Any]


class PacketBridge:
    def __init__(self, left_iface: str, right_iface: str, handlers: Iterable[PacketHandler]) -> None:
        self.left_iface = left_iface
        self.right_iface = right_iface
        self.handlers: List[PacketHandler] = list(handlers)
        self._running = True

    def _process_one(self, packet, out_iface: str) -> None:
        for handler in self.handlers:
            try:
                response = handler(packet)
            except Exception:
                response = None

            if response is not None:
                try:
                    sendp(response, iface=out_iface, verbose=False)
                except Exception:
                    pass
                return

        try:
            sendp(packet, iface=out_iface, verbose=False)
        except Exception:
            pass

    def _sniff_direction(self, in_iface: str, out_iface: str) -> None:
        def _callback(pkt):
            if self._running:
                self._process_one(pkt, out_iface)

        sniff(iface=in_iface, prn=_callback, store=False)

    def run_forever(self) -> None:
        t1 = threading.Thread(
            target=self._sniff_direction,
            args=(self.left_iface, self.right_iface),
            daemon=True,
        )
        t2 = threading.Thread(
            target=self._sniff_direction,
            args=(self.right_iface, self.left_iface),
            daemon=True,
        )

        t1.start()
        t2.start()

        try:
            while True:
                time.sleep(1.0)
        except KeyboardInterrupt:
            self._running = False