"""
CyberShield Wireless Security Platform
Threat Scoring Engine

Scoring rules:
    Unknown Device      -> +10 points (per currently-seen unknown device)
    Rogue Access Point  -> +20 points (per detected rogue AP)
    Hidden SSID         -> +15 points (per hidden SSID seen)
    Honeypot Attack     -> +25 points (per attack in the scoring window)

Threat Levels:
    0-20    -> SAFE
    21-50   -> WARNING
    51-100+ -> HIGH (capped at 100 for display purposes)
"""

from datetime import datetime, timedelta
from models import Device, Attack, ThreatHistory
from database import db

POINTS_UNKNOWN_DEVICE = 10
POINTS_ROGUE_AP = 20
POINTS_HIDDEN_SSID = 15
POINTS_HONEYPOT_ATTACK = 25

SCORING_WINDOW_MINUTES = 15  # attacks/devices considered "active" within this window


def calculate_threat_score():
    """
    Computes the current aggregate threat score based on recent activity.
    Returns a dict with score, level, and contributing counts.
    """
    window_start = datetime.utcnow() - timedelta(minutes=SCORING_WINDOW_MINUTES)

    unknown_devices = Device.query.filter(
        Device.trusted == False,  # noqa: E712
        Device.last_seen >= window_start,
    ).count()

    rogue_aps = Device.query.filter(
        Device.rogue_ap == True,  # noqa: E712
        Device.last_seen >= window_start,
    ).count()

    hidden_ssids = Device.query.filter(
        Device.hidden_ssid == True,  # noqa: E712
        Device.last_seen >= window_start,
    ).count()

    recent_attacks = Attack.query.filter(Attack.timestamp >= window_start).count()

    score = (
        unknown_devices * POINTS_UNKNOWN_DEVICE
        + rogue_aps * POINTS_ROGUE_AP
        + hidden_ssids * POINTS_HIDDEN_SSID
        + recent_attacks * POINTS_HONEYPOT_ATTACK
    )
    score = min(score, 100)  # cap displayed score at 100

    level = score_to_level(score)

    return {
        "score": score,
        "level": level,
        "unknown_devices": unknown_devices,
        "rogue_aps": rogue_aps,
        "hidden_ssids": hidden_ssids,
        "recent_attacks": recent_attacks,
        "total_attacks": Attack.query.count(),
    }


def score_to_level(score):
    if score <= 20:
        return "SAFE"
    elif score <= 50:
        return "WARNING"
    else:
        return "HIGH"


def record_threat_snapshot():
    """Persist a snapshot of the current threat score into threat_history."""
    result = calculate_threat_score()
    snapshot = ThreatHistory(
        score=result["score"],
        level=result["level"],
        unknown_devices=result["unknown_devices"],
        total_attacks=result["recent_attacks"],
    )
    db.session.add(snapshot)
    db.session.commit()
    return result
