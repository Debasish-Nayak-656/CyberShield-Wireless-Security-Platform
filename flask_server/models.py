"""
CyberShield Wireless Security Platform
SQLAlchemy ORM Models

Tables:
    devices         - discovered wireless devices (from ESP32 WIDS)
    attacks         - honeypot interaction logs (from ESP32 Honeypot)
    threat_history  - historical threat score / level snapshots
    whitelist       - trusted MAC addresses (separate from devices for clarity)
"""

from datetime import datetime
from database import db


class Device(db.Model):
    __tablename__ = "devices"

    id = db.Column(db.Integer, primary_key=True)
    mac_address = db.Column(db.String(32), unique=True, nullable=False, index=True)
    ssid = db.Column(db.String(128), nullable=True)
    rssi = db.Column(db.Integer, nullable=True)
    hidden_ssid = db.Column(db.Boolean, default=False)
    rogue_ap = db.Column(db.Boolean, default=False)
    channel = db.Column(db.Integer, nullable=True)
    encryption = db.Column(db.Integer, nullable=True)
    trusted = db.Column(db.Boolean, default=False)
    first_seen = db.Column(db.DateTime, default=datetime.utcnow)
    last_seen = db.Column(db.DateTime, default=datetime.utcnow)

    def to_dict(self):
        return {
            "id": self.id,
            "mac_address": self.mac_address,
            "ssid": self.ssid,
            "rssi": self.rssi,
            "hidden_ssid": self.hidden_ssid,
            "rogue_ap": self.rogue_ap,
            "channel": self.channel,
            "encryption": self.encryption,
            "trusted": self.trusted,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
        }


class Attack(db.Model):
    __tablename__ = "attacks"

    id = db.Column(db.Integer, primary_key=True)
    attacker_ip = db.Column(db.String(64), nullable=False)
    endpoint = db.Column(db.String(256), nullable=False)
    user_agent = db.Column(db.String(512), nullable=True)
    attack_type = db.Column(db.String(64), default="honeypot_interaction")
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, index=True)

    def to_dict(self):
        return {
            "id": self.id,
            "attacker_ip": self.attacker_ip,
            "endpoint": self.endpoint,
            "user_agent": self.user_agent,
            "attack_type": self.attack_type,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
        }


class ThreatHistory(db.Model):
    __tablename__ = "threat_history"

    id = db.Column(db.Integer, primary_key=True)
    score = db.Column(db.Integer, nullable=False)
    level = db.Column(db.String(32), nullable=False)
    unknown_devices = db.Column(db.Integer, default=0)
    total_attacks = db.Column(db.Integer, default=0)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, index=True)

    def to_dict(self):
        return {
            "id": self.id,
            "score": self.score,
            "level": self.level,
            "unknown_devices": self.unknown_devices,
            "total_attacks": self.total_attacks,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
        }


class Whitelist(db.Model):
    __tablename__ = "whitelist"

    id = db.Column(db.Integer, primary_key=True)
    mac_address = db.Column(db.String(32), unique=True, nullable=False)
    label = db.Column(db.String(128), nullable=True)
    added_on = db.Column(db.DateTime, default=datetime.utcnow)

    def to_dict(self):
        return {
            "id": self.id,
            "mac_address": self.mac_address,
            "label": self.label,
            "added_on": self.added_on.isoformat() if self.added_on else None,
        }


class AdminUser(db.Model):
    __tablename__ = "admin_users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    created_on = db.Column(db.DateTime, default=datetime.utcnow)
