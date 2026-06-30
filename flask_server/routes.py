"""
CyberShield Wireless Security Platform
Flask REST API Routes

Endpoints:
    POST   /api/device            - ESP32 WIDS reports a detected device
    GET    /api/devices           - list devices (optional ?trusted=0/1 filter)
    POST   /api/attack            - ESP32 Honeypot reports an attack/interaction
    GET    /api/attacks           - list attack logs
    GET    /api/threat-level      - current computed threat score/level
    GET    /api/dashboard         - aggregate dashboard summary
    POST   /api/add-whitelist     - add a trusted MAC address
    DELETE /api/remove-whitelist  - remove a trusted MAC address
    GET    /api/analytics/*       - chart data for the analytics page
    GET    /api/export/csv        - export attack logs as CSV
    GET    /api/export/pdf        - export a summary report as PDF
    POST   /api/login             - admin login (session-based)
    POST   /api/logout            - admin logout
"""

import csv
import io
from datetime import datetime, timedelta

from flask import Blueprint, request, jsonify, session, send_file
from werkzeug.security import check_password_hash

from database import db
from models import Device, Attack, ThreatHistory, Whitelist, AdminUser
from threat_engine import calculate_threat_score, record_threat_snapshot
from security import (
    require_device_token,
    require_login,
    rate_limited,
    is_valid_mac,
    sanitize_string,
)
from alerts import maybe_send_alerts

api = Blueprint("api", __name__, url_prefix="/api")


# ============================================================
# DEVICE ENDPOINTS (called by ESP32 #1 - WIDS)
# ============================================================

@api.route("/device", methods=["POST"])
@rate_limited
@require_device_token
def report_device():
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"error": "Invalid or missing JSON body."}), 400

    mac = sanitize_string(data.get("mac_address", ""), 32)
    if not is_valid_mac(mac):
        return jsonify({"error": "Invalid mac_address format."}), 400

    ssid = sanitize_string(data.get("ssid", ""), 128)
    rssi = data.get("rssi")
    hidden_ssid = bool(data.get("hidden_ssid", False))
    rogue_ap = bool(data.get("rogue_ap", False))
    channel = data.get("channel")
    encryption = data.get("encryption")

    device = Device.query.filter_by(mac_address=mac).first()
    is_known_whitelisted = Whitelist.query.filter_by(mac_address=mac).first() is not None

    if device:
        device.ssid = ssid or device.ssid
        device.rssi = rssi
        device.hidden_ssid = hidden_ssid
        device.rogue_ap = rogue_ap
        device.channel = channel
        device.encryption = encryption
        device.last_seen = datetime.utcnow()
        if is_known_whitelisted:
            device.trusted = True
    else:
        device = Device(
            mac_address=mac,
            ssid=ssid,
            rssi=rssi,
            hidden_ssid=hidden_ssid,
            rogue_ap=rogue_ap,
            channel=channel,
            encryption=encryption,
            trusted=is_known_whitelisted,
            first_seen=datetime.utcnow(),
            last_seen=datetime.utcnow(),
        )
        db.session.add(device)

    db.session.commit()

    snapshot = record_threat_snapshot()
    maybe_send_alerts(snapshot, reason=f"Device update: {mac}")

    return jsonify({"status": "ok", "device": device.to_dict()}), 201


@api.route("/devices", methods=["GET"])
@require_login
def list_devices():
    query = Device.query
    trusted_param = request.args.get("trusted")
    if trusted_param is not None:
        want_trusted = trusted_param in ("1", "true", "True")
        query = query.filter(Device.trusted == want_trusted)

    search = request.args.get("search")
    if search:
        like = f"%{sanitize_string(search, 64)}%"
        query = query.filter(
            db.or_(Device.mac_address.like(like), Device.ssid.like(like))
        )

    devices = query.order_by(Device.last_seen.desc()).all()
    return jsonify([d.to_dict() for d in devices])


# ============================================================
# ATTACK ENDPOINTS (called by ESP32 #2 - Honeypot)
# ============================================================

@api.route("/attack", methods=["POST"])
@rate_limited
@require_device_token
def report_attack():
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"error": "Invalid or missing JSON body."}), 400

    attacker_ip = sanitize_string(data.get("attacker_ip", ""), 64)
    endpoint = sanitize_string(data.get("endpoint", "/"), 256)
    user_agent = sanitize_string(data.get("user_agent", "unknown"), 512)

    if not attacker_ip:
        return jsonify({"error": "attacker_ip is required."}), 400

    attack_type = classify_attack(endpoint, user_agent)

    attack = Attack(
        attacker_ip=attacker_ip,
        endpoint=endpoint,
        user_agent=user_agent,
        attack_type=attack_type,
        timestamp=datetime.utcnow(),
    )
    db.session.add(attack)
    db.session.commit()

    snapshot = record_threat_snapshot()
    maybe_send_alerts(snapshot, reason=f"Honeypot hit from {attacker_ip} on {endpoint}")

    return jsonify({"status": "ok", "attack": attack.to_dict()}), 201


def classify_attack(endpoint: str, user_agent: str) -> str:
    endpoint_lower = endpoint.lower()
    ua_lower = (user_agent or "").lower()

    if "login" in endpoint_lower:
        return "credential_bruteforce_attempt"
    if "cgi-bin" in endpoint_lower or ".cgi" in endpoint_lower:
        return "cgi_exploit_probe"
    if "config" in endpoint_lower or ".bak" in endpoint_lower:
        return "config_disclosure_probe"
    if "nmap" in ua_lower or "masscan" in ua_lower:
        return "network_scanner"
    if "curl" in ua_lower or "python-requests" in ua_lower or "wget" in ua_lower:
        return "scripted_probe"
    return "honeypot_interaction"


@api.route("/attacks", methods=["GET"])
@require_login
def list_attacks():
    limit = request.args.get("limit", default=200, type=int)
    attacks = Attack.query.order_by(Attack.timestamp.desc()).limit(limit).all()
    return jsonify([a.to_dict() for a in attacks])


# ============================================================
# THREAT LEVEL / DASHBOARD
# ============================================================

@api.route("/threat-level", methods=["GET"])
@require_login
def threat_level():
    return jsonify(calculate_threat_score())


@api.route("/dashboard", methods=["GET"])
@require_login
def dashboard_summary():
    total_devices = Device.query.count()
    trusted_devices = Device.query.filter_by(trusted=True).count()
    unknown_devices = total_devices - trusted_devices
    total_attacks = Attack.query.count()
    threat = calculate_threat_score()

    return jsonify({
        "total_devices": total_devices,
        "trusted_devices": trusted_devices,
        "unknown_devices": unknown_devices,
        "total_attacks": total_attacks,
        "threat_score": threat["score"],
        "threat_level": threat["level"],
        "rogue_aps": threat["rogue_aps"],
        "hidden_ssids": threat["hidden_ssids"],
    })


# ============================================================
# WHITELIST MANAGEMENT
# ============================================================

@api.route("/add-whitelist", methods=["POST"])
@require_login
def add_whitelist():
    data = request.get_json(silent=True) or {}
    mac = sanitize_string(data.get("mac_address", ""), 32)
    label = sanitize_string(data.get("label", ""), 128)

    if not is_valid_mac(mac):
        return jsonify({"error": "Invalid mac_address format."}), 400

    existing = Whitelist.query.filter_by(mac_address=mac).first()
    if existing:
        existing.label = label or existing.label
    else:
        db.session.add(Whitelist(mac_address=mac, label=label))

    device = Device.query.filter_by(mac_address=mac).first()
    if device:
        device.trusted = True

    db.session.commit()
    return jsonify({"status": "ok", "message": f"{mac} added to whitelist."}), 201


@api.route("/remove-whitelist", methods=["DELETE"])
@require_login
def remove_whitelist():
    data = request.get_json(silent=True) or {}
    mac = sanitize_string(data.get("mac_address", ""), 32)

    if not is_valid_mac(mac):
        return jsonify({"error": "Invalid mac_address format."}), 400

    entry = Whitelist.query.filter_by(mac_address=mac).first()
    if not entry:
        return jsonify({"error": "MAC address not found in whitelist."}), 404

    db.session.delete(entry)

    device = Device.query.filter_by(mac_address=mac).first()
    if device:
        device.trusted = False

    db.session.commit()
    return jsonify({"status": "ok", "message": f"{mac} removed from whitelist."})


@api.route("/whitelist", methods=["GET"])
@require_login
def list_whitelist():
    entries = Whitelist.query.order_by(Whitelist.added_on.desc()).all()
    return jsonify([e.to_dict() for e in entries])


# ============================================================
# ANALYTICS (Chart.js data sources)
# ============================================================

@api.route("/analytics/attacks-per-hour", methods=["GET"])
@require_login
def analytics_attacks_per_hour():
    since = datetime.utcnow() - timedelta(hours=24)
    attacks = Attack.query.filter(Attack.timestamp >= since).all()

    buckets = {}
    for a in attacks:
        hour_key = a.timestamp.strftime("%H:00")
        buckets[hour_key] = buckets.get(hour_key, 0) + 1

    labels = sorted(buckets.keys())
    values = [buckets[h] for h in labels]
    return jsonify({"labels": labels, "values": values})


@api.route("/analytics/threat-trend", methods=["GET"])
@require_login
def analytics_threat_trend():
    history = ThreatHistory.query.order_by(ThreatHistory.timestamp.desc()).limit(50).all()
    history.reverse()
    return jsonify({
        "labels": [h.timestamp.strftime("%H:%M:%S") for h in history],
        "scores": [h.score for h in history],
        "levels": [h.level for h in history],
    })


@api.route("/analytics/unknown-devices-trend", methods=["GET"])
@require_login
def analytics_unknown_trend():
    history = ThreatHistory.query.order_by(ThreatHistory.timestamp.desc()).limit(50).all()
    history.reverse()
    return jsonify({
        "labels": [h.timestamp.strftime("%H:%M:%S") for h in history],
        "values": [h.unknown_devices for h in history],
    })


@api.route("/analytics/device-stats", methods=["GET"])
@require_login
def analytics_device_stats():
    total = Device.query.count()
    trusted = Device.query.filter_by(trusted=True).count()
    rogue = Device.query.filter_by(rogue_ap=True).count()
    hidden = Device.query.filter_by(hidden_ssid=True).count()
    unknown = total - trusted

    return jsonify({
        "labels": ["Trusted", "Unknown", "Rogue AP", "Hidden SSID"],
        "values": [trusted, unknown, rogue, hidden],
    })


# ============================================================
# EXPORT (CSV / PDF reports)
# ============================================================

@api.route("/export/csv", methods=["GET"])
@require_login
def export_csv():
    attacks = Attack.query.order_by(Attack.timestamp.desc()).all()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["ID", "Attacker IP", "Endpoint", "User-Agent", "Attack Type", "Timestamp"])
    for a in attacks:
        writer.writerow([a.id, a.attacker_ip, a.endpoint, a.user_agent, a.attack_type, a.timestamp])

    mem = io.BytesIO(output.getvalue().encode("utf-8"))
    return send_file(
        mem,
        mimetype="text/csv",
        as_attachment=True,
        download_name=f"cybershield_attacks_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.csv",
    )


@api.route("/export/pdf", methods=["GET"])
@require_login
def export_pdf():
    """
    Generates a simple PDF summary report using reportlab.
    """
    from reportlab.lib.pagesizes import A4
    from reportlab.pdfgen import canvas

    threat = calculate_threat_score()
    total_devices = Device.query.count()
    total_attacks = Attack.query.count()

    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4)
    width, height = A4

    c.setFont("Helvetica-Bold", 18)
    c.drawString(50, height - 60, "CyberShield Security Report")

    c.setFont("Helvetica", 11)
    c.drawString(50, height - 90, f"Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')} UTC")

    y = height - 130
    lines = [
        f"Current Threat Level: {threat['level']}",
        f"Current Threat Score: {threat['score']} / 100",
        f"Total Devices Tracked: {total_devices}",
        f"Total Attacks Logged: {total_attacks}",
        f"Unknown Devices (active window): {threat['unknown_devices']}",
        f"Rogue Access Points (active window): {threat['rogue_aps']}",
        f"Hidden SSIDs (active window): {threat['hidden_ssids']}",
        f"Recent Honeypot Attacks (active window): {threat['recent_attacks']}",
    ]
    for line in lines:
        c.drawString(50, y, line)
        y -= 22

    c.showPage()
    c.save()
    buf.seek(0)

    return send_file(
        buf,
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"cybershield_report_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.pdf",
    )


# ============================================================
# ADMIN AUTH
# ============================================================

@api.route("/login", methods=["POST"])
@rate_limited
def login():
    data = request.get_json(silent=True) or {}
    username = sanitize_string(data.get("username", ""), 64)
    password = data.get("password", "")

    user = AdminUser.query.filter_by(username=username).first()
    if not user or not check_password_hash(user.password_hash, password):
        return jsonify({"error": "Invalid username or password."}), 401

    session["logged_in"] = True
    session["username"] = username
    return jsonify({"status": "ok", "message": "Logged in successfully."})


@api.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return jsonify({"status": "ok", "message": "Logged out."})


@api.route("/session", methods=["GET"])
def session_status():
    return jsonify({"logged_in": bool(session.get("logged_in")), "username": session.get("username")})
