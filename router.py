"""Router adapters. A device is reported Blocked only when the router itself confirms it."""
import json
import os
import urllib.error
import urllib.request
from urllib.parse import urlparse

RULE_PREFIX = "SentinelX-block-"


class RouterError(Exception):
    pass


class ManualRequired(RouterError):
    pass


class ManualRouter:
    """Default. Consumer routers such as TP-Link and V-SOL units expose no documented control API,
    so this adapter never changes anything and never claims a device is blocked."""
    name, automatic, host = "Manual (router web interface)", False, ""

    def status(self):
        return {"adapter": self.name, "automatic": False,
                "note": "No supported router API is configured. Access status cannot be confirmed from here."}

    def blocked(self):
        return None

    def block(self, mac):
        raise ManualRequired("This router cannot be controlled automatically. Follow the steps shown, then confirm on the router.")

    unblock = block

    def steps(self, mac, action):
        verb = "Add" if action == "block" else "Remove"
        return [f"Open your router's admin page (often http://192.168.1.1) and sign in as administrator.",
                "Go to the MAC filter / access control page (TP-Link: Advanced > Wireless > MAC Filtering; V-SOL: firewall or MAC filter page).",
                f"{verb} this MAC address in the block list: {mac}. Save and apply.",
                "Check on the device that internet access changed. SentinelX keeps this device as Unverified because the router did not confirm."]


class OpenWrtRouter:
    """OpenWrt via its documented ubus JSON-RPC (/ubus). Creates a lan->wan REJECT firewall rule per MAC."""
    name, automatic = "OpenWrt firewall (ubus JSON-RPC)", True

    def __init__(self, url, user, password):
        self.url, self.user, self.password = url.rstrip("/"), user, password
        self.host = urlparse(self.url).hostname or ""

    def status(self):
        try:
            self._session()
            return {"adapter": self.name, "automatic": True, "connected": True, "note": f"Connected to {self.host}."}
        except RouterError as exc:
            return {"adapter": self.name, "automatic": True, "connected": False, "note": str(exc)}

    def _rpc(self, sid, obj, method, args=None):
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "call", "params": [sid, obj, method, args or {}]}).encode()
        req = urllib.request.Request(self.url + "/ubus", body, {"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=8) as resp:
                data = json.load(resp)
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise RouterError(f"Cannot reach router at {self.url}: {exc}")
        res = data.get("result")
        if not res or res[0] != 0:
            raise RouterError(f"Router rejected {obj}.{method} (ubus code {res[0] if res else data.get('error')}).")
        return res[1] if len(res) > 1 else {}

    def _session(self):
        r = self._rpc("0" * 32, "session", "login", {"username": self.user, "password": self.password, "timeout": 300})
        return r["ubus_rpc_session"]

    def _rules(self, sid):
        vals = self._rpc(sid, "uci", "get", {"config": "firewall", "type": "rule"}).get("values", {})
        out = {}
        for sec, v in vals.items():
            if str(v.get("name", "")).startswith(RULE_PREFIX) and v.get("enabled", "1") != "0":
                macs = v.get("src_mac", [])
                for m in ([macs] if isinstance(macs, str) else macs):
                    out.setdefault(m.upper().replace("-", ":"), []).append(sec)
        return out

    def blocked(self):
        return set(self._rules(self._session()))

    def _apply(self, sid):
        self._rpc(sid, "uci", "commit", {"config": "firewall"})
        self._rpc(sid, "rc", "init", {"name": "firewall", "action": "reload"})

    def block(self, mac):
        sid = self._session()
        if mac not in self._rules(sid):
            self._rpc(sid, "uci", "add", {"config": "firewall", "type": "rule", "values": {
                "name": RULE_PREFIX + mac, "src": "lan", "dest": "wan", "src_mac": mac, "proto": "all", "target": "REJECT"}})
            self._apply(sid)
        if mac not in self._rules(sid):
            raise RouterError("The router did not confirm the block rule. The device is NOT confirmed blocked.")

    def unblock(self, mac):
        sid = self._session()
        for sec in self._rules(sid).get(mac, []):
            self._rpc(sid, "uci", "delete", {"config": "firewall", "section": sec})
        self._apply(sid)
        if mac in self._rules(sid):
            raise RouterError("The router did not confirm removal of the block rule. The device may still be blocked.")


def get_router():
    if os.environ.get("SENTINELX_ROUTER_TYPE", "manual").lower() == "openwrt":
        url, pw = os.environ.get("SENTINELX_ROUTER_URL", ""), os.environ.get("SENTINELX_ROUTER_PASSWORD", "")
        if url and pw:
            return OpenWrtRouter(url, os.environ.get("SENTINELX_ROUTER_USER", "root"), pw)
    return ManualRouter()
