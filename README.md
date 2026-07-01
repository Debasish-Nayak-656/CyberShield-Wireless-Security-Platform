# 🔐 CyberShield Wireless Security Platform

A distributed IoT cybersecurity monitoring system that simulates a miniature
Security Operations Center (SOC) for wireless networks — combining a
wireless intrusion detection sensor, an IoT honeypot, a physical hardware
alert console, and a full-stack web dashboard with real-time analytics.

![Status](https://img.shields.io/badge/status-active-00ff9c)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Flask](https://img.shields.io/badge/flask-3.0-black)
![ESP32](https://img.shields.io/badge/ESP32-Arduino%20IDE-red)
![License](https://img.shields.io/badge/license-MIT-lightgrey)

![CyberShield Architecture](docs/architecture.png)

---

## Overview

CyberShield monitors the wireless space around it the way a small SOC would
monitor a network: it watches for devices that shouldn't be there, sets a
trap for attackers, scores the overall risk in real time, and surfaces all
of it on a live dashboard — with a physical console that lights up red when
things get serious.

The platform is built from three pieces of hardware and one web backend:

- **ESP32 #1 — Wireless Intrusion Detection Sensor (WIDS):** continuously
  scans nearby WiFi, tracks every device by MAC and RSSI, and flags hidden
  SSIDs and rogue access points.
- **ESP32 #2 — IoT Honeypot Node:** broadcasts a deliberately vulnerable-looking
  "IP camera" network with a fake admin login page, logging every attacker
  interaction (IP, endpoint, user-agent, timestamp).
- **Arduino Uno — Threat Alert Controller:** a physical console with LEDs,
  a buzzer, and an LCD that reflects the current threat level in real life,
  not just on a screen.
- **Flask Backend + Dashboard:** aggregates everything, runs a threat scoring
  engine, and serves a dark-themed SOC-style web dashboard with live charts,
  device/attack tables, whitelist management, and report export.

---

## Features

- Continuous wireless network scanning with MAC/RSSI/SSID tracking.
- Hidden SSID and rogue access point detection.
- Fully functional IoT honeypot with simulated vulnerable login + CGI endpoints.
- Weighted threat scoring engine with three escalation levels (SAFE / WARNING / HIGH).
- Live SOC dashboard: device monitor, attack logs, analytics, whitelist manager, settings.
- Real-time updates via WebSocket (Flask-SocketIO) in addition to polling.
- Telegram and email alerting on threat escalation.
- CSV and PDF report export.
- Physical hardware alert console (LEDs + buzzer + LCD) driven by a Python serial bridge.
- Token-authenticated device APIs, session-authenticated dashboard APIs, input validation, and rate limiting.

---

## Architecture

```
ESP32 #1 (WIDS) ──┐
                   ├──HTTP POST──▶  Flask Backend  ──SQLite──▶  devices / attacks / threat_history
ESP32 #2 (Honeypot)┘                     │
                                          ├──WebSocket/REST──▶  Browser Dashboard (Chart.js)
                                          └──Serial Bridge───▶  Arduino Uno (LED/Buzzer/LCD)
```

See [`docs/architecture.png`](docs/architecture.png) for the full diagram and
[`docs/wiring_diagram.md`](docs/wiring_diagram.md) for hardware wiring.

---

## Hardware Components

| Component | Role |
|---|---|
| ESP32 Dev Board ×2 | WIDS sensor + Honeypot node |
| Arduino Uno ×1 | Threat alert controller |
| Green / Yellow / Red LEDs | Threat level indicators |
| Buzzer | Critical alert sound |
| 16x2 I2C LCD | On-device threat readout |
| Breadboard, jumpers, 220Ω resistors | Wiring |

## Software Components

| Layer | Technology |
|---|---|
| Firmware | Arduino IDE (C++), ArduinoJson, LiquidCrystal_I2C |
| Backend | Python, Flask, Flask-SQLAlchemy, Flask-SocketIO |
| Database | SQLite |
| Frontend | HTML5, CSS3, vanilla JavaScript, Chart.js |
| Reporting | ReportLab (PDF), built-in CSV export |
| Hardware Bridge | PySerial |

---

## Project Structure

```
CyberShield/
├── esp32_wids/             ESP32 #1 — Wireless Intrusion Detection Sensor
│   └── wids.ino
├── esp32_honeypot/         ESP32 #2 — IoT Honeypot Node
│   └── honeypot.ino
├── arduino_alert/          Arduino Uno — Threat Alert Controller
│   └── alert.ino
├── flask_server/
│   ├── app.py              Main entrypoint (routes, WebSocket, error handlers)
│   ├── database.py         SQLAlchemy init + admin seeding
│   ├── models.py           ORM models (devices, attacks, threat_history, whitelist)
│   ├── routes.py           All REST API endpoints
│   ├── threat_engine.py    Threat scoring logic
│   ├── security.py         Auth, rate limiting, input validation
│   ├── alerts.py           Telegram / email alert integrations
│   ├── serial_bridge.py    Bridges Flask threat data to the Arduino over USB
│   ├── requirements.txt
│   └── templates/          Jinja2 templates (dashboard, devices, attacks, analytics, whitelist, settings, login)
├── static/
│   ├── css/style.css       SOC console dark theme
│   └── js/main.js
├── database/               SQLite file is created here at first run
├── docs/
│   ├── architecture.png / architecture.svg
│   ├── wiring_diagram.md
│   ├── api_documentation.md
│   └── setup_guide.md
└── README.md
```

---

## Installation

```bash
git clone https://github.com/Debasish-Nayak-656/CyberShield-Wireless-Security-Platform.git
cd CyberShield-Wireless-Security-Platform/flask_server
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
python3 app.py
```

Then open `http://localhost:5000` and log in with `admin` / `ChangeMe123!`.

Full hardware flashing and wiring instructions are in
[`docs/setup_guide.md`](docs/setup_guide.md).

## Configuration

| Variable | Purpose | Default |
|---|---|---|
| `CYBERSHIELD_API_TOKEN` | Shared bearer token for ESP32 device endpoints | `CHANGE_ME_SUPER_SECRET_TOKEN` |
| `CYBERSHIELD_SECRET_KEY` | Flask session signing key | dev fallback (change in production) |
| `TELEGRAM_BOT_TOKEN` / `TELEGRAM_CHAT_ID` | Telegram alert integration | unset → disabled |
| `SMTP_HOST` / `SMTP_PORT` / `SMTP_USER` / `SMTP_PASSWORD` / `ALERT_EMAIL_TO` | Email alert integration | unset → disabled |

See [`docs/api_documentation.md`](docs/api_documentation.md) for the full
REST API reference.

---

## Screenshots

> Run the dashboard locally and replace this section with your own
> screenshots — recommended pages: Dashboard (threat gauge), Device Monitor,
> Attack Logs, Threat Analytics.

```
docs/screenshots/dashboard.png
docs/screenshots/devices.png
docs/screenshots/attacks.png
docs/screenshots/analytics.png
```

---

## Future Enhancements

- Mobile companion app for push notifications
- Machine-learning-based anomaly scoring instead of static weights
- Multi-site deployment with a central aggregation server
- Bluetooth Low Energy (BLE) device scanning alongside WiFi
- Role-based access control for multi-analyst SOC teams
- Integration with external threat intelligence feeds (AbuseIPDB, etc.)

---

## License

This project is released under the MIT License. See `LICENSE` for details.

---

## Author

Built by **Debasish Nayak** — final-year Computer Science Engineering
student focused on cybersecurity and embedded systems.
GitHub: [Debasish-Nayak-656](https://github.com/Debasish-Nayak-656)
