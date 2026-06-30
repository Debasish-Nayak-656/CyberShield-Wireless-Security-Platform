"""
CyberShield Wireless Security Platform
Alert Integrations: Telegram + Email

These are best-effort, non-blocking notifications triggered when the
threat level escalates. Configure via environment variables; if not
configured, calls are silently skipped (no crash).
"""

import os
import smtplib
import requests
from email.mime.text import MIMEText

TELEGRAM_BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "")
TELEGRAM_CHAT_ID = os.environ.get("TELEGRAM_CHAT_ID", "")

SMTP_HOST = os.environ.get("SMTP_HOST", "")
SMTP_PORT = int(os.environ.get("SMTP_PORT", "587"))
SMTP_USER = os.environ.get("SMTP_USER", "")
SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD", "")
ALERT_EMAIL_TO = os.environ.get("ALERT_EMAIL_TO", "")

# Avoid alert spam: only notify once per level escalation
_last_alert_level = {"level": "SAFE"}


def maybe_send_alerts(snapshot: dict, reason: str = ""):
    """Send Telegram/Email alerts only when threat level escalates to WARNING or HIGH."""
    level = snapshot.get("level", "SAFE")
    previous = _last_alert_level["level"]

    severity_rank = {"SAFE": 0, "WARNING": 1, "HIGH": 2}
    if severity_rank.get(level, 0) > severity_rank.get(previous, 0):
        message = (
            f"CyberShield Alert: Threat level escalated to {level} "
            f"(score {snapshot.get('score')}). {reason}"
        )
        send_telegram_alert(message)
        send_email_alert(f"CyberShield Alert - {level}", message)

    _last_alert_level["level"] = level


def send_telegram_alert(message: str):
    if not TELEGRAM_BOT_TOKEN or not TELEGRAM_CHAT_ID:
        return
    try:
        url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
        requests.post(url, json={"chat_id": TELEGRAM_CHAT_ID, "text": message}, timeout=5)
    except Exception as e:
        print(f"[ALERTS] Telegram send failed: {e}")


def send_email_alert(subject: str, body: str):
    if not SMTP_HOST or not SMTP_USER or not SMTP_PASSWORD or not ALERT_EMAIL_TO:
        return
    try:
        msg = MIMEText(body)
        msg["Subject"] = subject
        msg["From"] = SMTP_USER
        msg["To"] = ALERT_EMAIL_TO

        with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=10) as server:
            server.starttls()
            server.login(SMTP_USER, SMTP_PASSWORD)
            server.send_message(msg)
    except Exception as e:
        print(f"[ALERTS] Email send failed: {e}")
