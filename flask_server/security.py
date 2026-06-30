"""
CyberShield Wireless Security Platform
Security helpers: API token auth, rate limiting, input validation
"""

import os
import re
import time
from functools import wraps
from flask import request, jsonify, session

API_TOKEN = os.environ.get("CYBERSHIELD_API_TOKEN", "CHANGE_ME_SUPER_SECRET_TOKEN")

MAC_REGEX = re.compile(r"^([0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}$")
IP_REGEX = re.compile(
    r"^(25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)){3}$"
)

# ---------------- SIMPLE IN-MEMORY RATE LIMITER ----------------
_request_log = {}  # ip -> list[timestamps]
RATE_LIMIT_WINDOW_SECONDS = 60
RATE_LIMIT_MAX_REQUESTS = 120  # generous, since two ESP32s POST frequently


def rate_limited(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        client_ip = request.remote_addr or "unknown"
        now = time.time()
        bucket = _request_log.setdefault(client_ip, [])
        # purge old entries
        bucket[:] = [t for t in bucket if now - t < RATE_LIMIT_WINDOW_SECONDS]
        if len(bucket) >= RATE_LIMIT_MAX_REQUESTS:
            return jsonify({"error": "Rate limit exceeded. Try again shortly."}), 429
        bucket.append(now)
        return f(*args, **kwargs)
    return wrapper


# ---------------- DEVICE TOKEN AUTH (for ESP32 endpoints) ----------------
def require_device_token(f):
    """Validates the Authorization: Bearer <token> header used by the ESP32 devices."""
    @wraps(f)
    def wrapper(*args, **kwargs):
        auth_header = request.headers.get("Authorization", "")
        token = auth_header.replace("Bearer ", "").strip()
        if token != API_TOKEN:
            return jsonify({"error": "Unauthorized: invalid or missing API token."}), 401
        return f(*args, **kwargs)
    return wrapper


# ---------------- SESSION AUTH (for dashboard admin actions) ----------------
def require_login(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if not session.get("logged_in"):
            return jsonify({"error": "Unauthorized: please log in."}), 401
        return f(*args, **kwargs)
    return wrapper


# ---------------- INPUT VALIDATION ----------------
def is_valid_mac(mac: str) -> bool:
    return bool(mac and MAC_REGEX.match(mac.strip()))


def is_valid_ip(ip: str) -> bool:
    return bool(ip and IP_REGEX.match(ip.strip()))


def sanitize_string(value: str, max_length: int = 256) -> str:
    if value is None:
        return ""
    value = str(value).strip()
    return value[:max_length]
