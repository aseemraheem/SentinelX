"""Device discovery (read-only ARP table, local /24 only) plus SQLite storage for devices and the audit log."""
import ipaddress
import re
import socket
import sqlite3
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, wait
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent / "sentinelx.db"
IS_WIN = sys.platform.startswith("win")
PAIR = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})\D+?((?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2})")
_scan_lock = __import__("threading").Lock()


def query(sql, args=(), write=False):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(sql, args).fetchall()
        if write:
            conn.commit()
        return rows
    finally:
        conn.close()


def init_db():
    query("CREATE TABLE IF NOT EXISTS devices(mac TEXT PRIMARY KEY, ip TEXT, hostname TEXT, first_seen TEXT, last_seen TEXT)", write=True)
    query("CREATE TABLE IF NOT EXISTS activity(id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, actor TEXT, action TEXT, mac TEXT, ip TEXT, result TEXT, detail TEXT)", write=True)


def norm_mac(mac):
    return mac.strip().upper().replace("-", ":")


def now():
    return time.strftime("%Y-%m-%d %H:%M:%S")


def arp_table(text=None):
    """Return {MAC: IP} for private unicast neighbours."""
    if text is None:
        try:
            text = subprocess.run(["arp", "-a" if IS_WIN else "-an"], capture_output=True, text=True, timeout=10).stdout
        except (OSError, subprocess.SubprocessError):
            return {}
    found = {}
    for line in text.splitlines():
        m = PAIR.search(line)
        if not m:
            continue
        ip, mac = m.group(1), norm_mac(m.group(2))
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if addr.is_private and not addr.is_multicast and not ip.endswith(".255") and not mac.startswith(("FF:FF", "01:00:5E")):
            found[mac] = ip
    return found


def local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))  # UDP connect sends no packet
        return s.getsockname()[0]
    except OSError:
        return None
    finally:
        s.close()


def _ping(ip):
    cmd = ["ping", "-n", "1", "-w", "400", ip] if IS_WIN else ["ping", "-c", "1", "-W", "1", ip]
    try:
        subprocess.run(cmd, capture_output=True, timeout=3)
    except (OSError, subprocess.SubprocessError):
        pass


def sweep():
    """Ping the host's own private /24 so the OS ARP cache lists every device on it."""
    ip = local_ip()
    if not ip or not ipaddress.ip_address(ip).is_private:
        raise RuntimeError("No private local network found on this computer.")
    if not _scan_lock.acquire(blocking=False):
        raise RuntimeError("A scan is already running.")
    try:
        hosts = [str(h) for h in ipaddress.ip_network(ip + "/24", strict=False).hosts()]
        with ThreadPoolExecutor(64) as ex:
            list(ex.map(_ping, hosts))
    finally:
        _scan_lock.release()


def _host(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except OSError:
        return ""


def list_known():
    rows = [dict(r) for r in query("SELECT * FROM devices")]
    return sorted(rows, key=lambda d: ipaddress.ip_address(d["ip"]))


def refresh():
    seen = arp_table()
    ex = ThreadPoolExecutor(16)
    futs = {m: ex.submit(_host, ip) for m, ip in seen.items()}
    wait(futs.values(), timeout=4)
    ex.shutdown(wait=False)
    for mac, ip in seen.items():
        old = query("SELECT hostname FROM devices WHERE mac=?", (mac,))
        host = (futs[mac].result() if futs[mac].done() else "") or (old[0]["hostname"] if old else "")
        if old:
            query("UPDATE devices SET ip=?, hostname=?, last_seen=? WHERE mac=?", (ip, host, now(), mac), True)
        else:
            query("INSERT INTO devices VALUES(?,?,?,?,?)", (mac, ip, host, now(), now()), True)
    return [dict(d, online=d["mac"] in seen) for d in list_known()]


def log(actor, action, mac, ip, result, detail=""):
    query("INSERT INTO activity(ts,actor,action,mac,ip,result,detail) VALUES(?,?,?,?,?,?,?)", (now(), actor, action, mac, ip, result, detail), True)


def recent_log(limit=50):
    return [dict(r) for r in query("SELECT ts,actor,action,mac,ip,result,detail FROM activity ORDER BY id DESC LIMIT ?", (limit,))]
