"""Live packet monitor (Scapy). Stores header metadata only, never payloads."""
import ctypes
import os
import sys
import threading
import time
from collections import deque

try:
    from scapy.all import AsyncSniffer, ICMP, IP, IPv6, TCP, UDP, get_working_ifaces
    SCAPY_OK = True
except Exception:  # Scapy missing or capture library unavailable
    SCAPY_OK = False

PROTOS = ("TCP", "UDP", "DNS", "HTTP", "HTTPS", "ICMP", "Other")
IS_WIN = sys.platform.startswith("win")


class MonitorError(Exception):
    pass


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin()) if IS_WIN else os.geteuid() == 0
    except Exception:
        return False


def npcap_installed():
    if not IS_WIN:
        return None
    sysdir = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
    return any(os.path.exists(os.path.join(sysdir, p)) for p in (r"Npcap\wpcap.dll", "wpcap.dll"))


def classify(proto, sport, dport):
    """Label by well-known port. UDP/443 (QUIC) counts as HTTPS."""
    if proto in ("TCP", "UDP"):
        ports = {sport, dport}
        if 53 in ports:
            return "DNS"
        if 443 in ports:
            return "HTTPS"
        if ports & {80, 8080}:
            return "HTTP"
    return proto


class PacketMonitor:
    def __init__(self, max_packets=500):
        self._lock = threading.Lock()
        self._sniffer = None
        self._max = max_packets
        self.iface = None
        self.error = ""
        self._reset()

    def _reset(self):
        self._packets = deque(maxlen=self._max)
        self._next_id = 1
        self._totals = dict.fromkeys(PROTOS, 0)
        self._bytes = self._count = 0
        self._history = deque(maxlen=60)
        self._sec = int(time.time())
        self._sec_pkts = self._sec_bytes = 0

    @property
    def running(self):
        return bool(self._sniffer and getattr(self._sniffer, "running", False))

    def system(self):
        return {"scapy": SCAPY_OK, "npcap": npcap_installed(), "admin": is_admin(),
                "platform": sys.platform}

    def interfaces(self):
        if not SCAPY_OK:
            return []
        try:
            return [{"id": i.name, "label": f"{getattr(i, 'description', '') or i.name} ({i.name})"}
                    for i in get_working_ifaces()]
        except Exception:
            return []

    def start(self, iface=None):
        if not SCAPY_OK:
            raise MonitorError("Scapy is not installed or failed to load. Run: pip install scapy")
        if IS_WIN and not npcap_installed():
            raise MonitorError("Npcap is not installed. Install it from https://npcap.com "
                               "(tick 'WinPcap API-compatible mode'), then restart this app.")
        with self._lock:
            if self.running:
                raise MonitorError("Monitoring is already running.")
            self._reset()
            self.error = ""
            try:
                sniffer = AsyncSniffer(iface=iface or None, prn=self._handle, store=False)
                sniffer.start()
                time.sleep(0.6)  # permission/driver errors surface in the sniffer thread
                err = getattr(sniffer, "exception", None)
                if err is not None or not sniffer.running:
                    raise err or RuntimeError("capture thread stopped immediately")
            except Exception as exc:
                self.error = self._explain(exc)
                raise MonitorError(self.error)
            self._sniffer, self.iface = sniffer, iface or "default interface"

    def stop(self):
        with self._lock:
            sniffer, self._sniffer = self._sniffer, None
        if sniffer:
            try:
                sniffer.stop()
            except Exception:
                pass

    @staticmethod
    def _explain(exc):
        text = str(exc).lower()
        if "permission" in text or "denied" in text or "operation not permitted" in text:
            return "Permission denied. Run the terminal as Administrator (Windows) or with sudo (Linux/macOS)."
        if "winpcap" in text or "npcap" in text or "wpcap" in text:
            return "Npcap is missing or not usable. Install it from https://npcap.com and restart."
        return f"Could not start capture: {exc}"

    def _handle(self, pkt):
        """Record header fields only. The payload layer is never read."""
        try:
            l3 = pkt[IP] if IP in pkt else pkt[IPv6] if IPv6 in pkt else None
            if l3 is None:
                return
            sport = dport = 0
            if TCP in pkt:
                proto, sport, dport = "TCP", pkt[TCP].sport, pkt[TCP].dport
            elif UDP in pkt:
                proto, sport, dport = "UDP", pkt[UDP].sport, pkt[UDP].dport
            elif ICMP in pkt:
                proto = "ICMP"
            else:
                proto = "Other"
            label = classify(proto, sport, dport)
            size = len(pkt)
            now = time.time()
            with self._lock:
                self._roll(int(now))
                self._packets.append({"id": self._next_id, "t": time.strftime("%H:%M:%S", time.localtime(now)),
                                      "s": l3.src, "sp": sport, "d": l3.dst, "dp": dport,
                                      "proto": label, "size": size})
                self._next_id += 1
                self._totals[label] += 1
                self._count += 1
                self._bytes += size
                self._sec_pkts += 1
                self._sec_bytes += size
        except Exception:
            pass  # never let one malformed packet stop the capture

    def _roll(self, now_sec):
        if now_sec - self._sec > 60:
            self._sec = now_sec - 60
        while self._sec < now_sec:
            self._history.append({"t": time.strftime("%H:%M:%S", time.localtime(self._sec)),
                                  "pkts": self._sec_pkts, "bytes": self._sec_bytes})
            self._sec_pkts = self._sec_bytes = 0
            self._sec += 1

    def snapshot(self, since=0):
        with self._lock:
            self._roll(int(time.time()))
            return {"running": self.running, "iface": self.iface, "error": self.error,
                    "count": self._count, "bytes": self._bytes, "totals": dict(self._totals),
                    "history": list(self._history),
                    "packets": [p for p in self._packets if p["id"] > since][-200:],
                    "last_id": self._next_id - 1, "system": self.system()}
