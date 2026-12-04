import hmac
import os
import secrets
import time
from functools import wraps
from pathlib import Path

from flask import Flask, abort, jsonify, request, send_from_directory, session

import devices
from monitor import MonitorError, PacketMonitor
from router import ManualRequired, RouterError, get_router

# All project files live in the same folder as this script.
BASE_DIR = Path(__file__).resolve().parent

# Disable Flask's default static/templates folders; files are served explicitly below.
app = Flask(__name__, static_folder=None, template_folder=None)
app.secret_key = secrets.token_bytes(32)  # sessions end when the server restarts
app.config.update(SESSION_COOKIE_SAMESITE="Strict", SESSION_COOKIE_HTTPONLY=True)
monitor = PacketMonitor()
router = get_router()
devices.init_db()
ADMIN_PW = os.environ.get("SENTINELX_ADMIN_PASSWORD", "")
SESSION_SECONDS = 900
lockout = {"fails": 0, "until": 0.0}

# Only these files are public, so app.py and .gitignore are never exposed.
PUBLIC_FILES = {"style.css", "app.js"}
REQUIRED_FILES = ("index.html", "style.css", "app.js")


def missing_files():
    return [name for name in REQUIRED_FILES if not (BASE_DIR / name).is_file()]


@app.route("/")
@app.route("/index.html")
def index():
    return send_from_directory(BASE_DIR, "index.html")


@app.route("/favicon.ico")
def favicon():
    return "", 204  # no icon file; avoids a harmless 404 in the console


@app.route("/api/health")
def api_health():
    return jsonify(ok=not missing_files(), files={n: (BASE_DIR / n).is_file() for n in REQUIRED_FILES})


@app.errorhandler(404)
def not_found(_):
    if request.path.startswith("/api/"):
        return jsonify(error=f"No API route {request.path}. See the route list printed at startup."), 404
    gone = missing_files()
    hint = (f"Missing from the folder that contains app.py: {', '.join(gone)}." if gone
            else "Dashboard files are present. Open http://127.0.0.1:5000/ (valid pages: /, /index.html).")
    return f"404 Not Found: {request.path}\n{hint}\n", 404, {"Content-Type": "text/plain; charset=utf-8"}


@app.route("/api/interfaces")
def api_interfaces():
    return jsonify(interfaces=monitor.interfaces())


@app.route("/api/stats")
def api_stats():
    return jsonify(monitor.snapshot(request.args.get("since", 0, type=int)))


@app.route("/api/monitor/start", methods=["POST"])
def api_start():
    if not request.is_json:  # forces a CORS preflight, blocking cross-site form posts
        return jsonify(error="Expected application/json."), 415
    iface = (request.get_json(silent=True) or {}).get("iface") or None
    if iface and iface not in {i["id"] for i in monitor.interfaces()}:
        return jsonify(error="Unknown network interface."), 400
    try:
        monitor.start(iface)
    except MonitorError as exc:
        return jsonify(error=str(exc)), 400
    return jsonify(running=True)


@app.route("/api/monitor/stop", methods=["POST"])
def api_stop():
    if not request.is_json:
        return jsonify(error="Expected application/json."), 415
    monitor.stop()
    return jsonify(running=False)


def need_json():
    return None if request.is_json else (jsonify(error="Expected application/json."), 415)


def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if request.method == "POST" and need_json():
            return need_json()
        if session.get("admin_until", 0) < time.time():
            return jsonify(error="Administrator sign-in required."), 401
        return fn(*args, **kwargs)
    return wrapper


def is_admin():
    return session.get("admin_until", 0) > time.time()


@app.route("/api/access/status")
def api_access_status():
    return jsonify(configured=bool(ADMIN_PW), authed=is_admin(), router=router.status())


@app.route("/api/auth/login", methods=["POST"])
def api_login():
    if need_json():
        return need_json()
    if not ADMIN_PW:
        return jsonify(error="Access control is disabled. Set SENTINELX_ADMIN_PASSWORD and restart."), 403
    if time.time() < lockout["until"]:
        return jsonify(error="Too many failed attempts. Wait a minute and try again."), 429
    pw = str((request.get_json(silent=True) or {}).get("password", ""))
    if hmac.compare_digest(pw.encode(), ADMIN_PW.encode()):
        lockout["fails"] = 0
        session["admin_until"] = time.time() + SESSION_SECONDS
        devices.log("admin", "login", "", "", "success")
        return jsonify(ok=True)
    lockout["fails"] += 1
    if lockout["fails"] >= 5:
        lockout.update(fails=0, until=time.time() + 60)
    devices.log("unknown", "login", "", "", "failed")
    return jsonify(error="Incorrect password."), 401


@app.route("/api/auth/logout", methods=["POST"])
def api_logout():
    session.clear()
    return jsonify(ok=True)


@app.route("/api/devices")
def api_devices():
    found = devices.refresh()
    try:
        blocked, router_error = router.blocked(), ""
    except RouterError as exc:
        blocked, router_error = None, str(exc)
    for d in found:
        d["name"] = d["hostname"] or "Unknown device"
        d["access"] = "Unverified" if blocked is None else "Blocked" if d["mac"] in blocked else "Allowed"
    return jsonify(devices=found, router_error=router_error)


@app.route("/api/devices/scan", methods=["POST"])
def api_scan():
    if need_json():
        return need_json()
    try:
        devices.sweep()
    except RuntimeError as exc:
        return jsonify(error=str(exc)), 409
    return jsonify(ok=True)


def change_access(action):
    mac = devices.norm_mac(str((request.get_json(silent=True) or {}).get("mac", "")))
    dev = next((d for d in devices.list_known() if d["mac"] == mac), None)
    if not dev:
        return jsonify(error="Unknown device. Scan the network first."), 404
    if router.host and dev["ip"] == router.host:
        return jsonify(error="Refusing to change the router itself."), 400
    try:
        (router.block if action == "block" else router.unblock)(mac)
    except ManualRequired as exc:
        devices.log("admin", action + "-manual-steps", mac, dev["ip"], "not-applied", str(exc))
        return jsonify(error=str(exc), steps=router.steps(mac, action)), 501
    except RouterError as exc:
        devices.log("admin", action, mac, dev["ip"], "failed", str(exc))
        return jsonify(error=str(exc)), 502
    devices.log("admin", action, mac, dev["ip"], "confirmed", "Confirmed by router configuration read-back")
    return jsonify(ok=True, access="Blocked" if action == "block" else "Allowed")


@app.route("/api/access/block", methods=["POST"])
@admin_required
def api_block():
    return change_access("block")


@app.route("/api/access/allow", methods=["POST"])
@admin_required
def api_allow():
    return change_access("allow")


@app.route("/api/access/log")
@admin_required
def api_log():
    return jsonify(log=devices.recent_log())


@app.route("/<path:filename>")
def public_file(filename):
    if filename not in PUBLIC_FILES:
        abort(404)
    return send_from_directory(BASE_DIR, filename)


if __name__ == "__main__":
    if missing_files():
        print(f"WARNING: missing {', '.join(missing_files())} in {BASE_DIR}. The dashboard will return 404 until they are there.")
    print("Routes:")
    for rule in sorted(app.url_map.iter_rules(), key=lambda r: r.rule):
        print(f"  {','.join(sorted(rule.methods - {'HEAD', 'OPTIONS'})):<5} {rule.rule}")
    print("Dashboard: http://127.0.0.1:5000/")
    # Bound to localhost only; the reloader is off so capture is not restarted mid-run.
    app.run(host="127.0.0.1", port=5000, debug=False, use_reloader=False)
