# CyberShield Setup Guide

## 1. Prerequisites

- Python 3.10+
- Arduino IDE 2.x with ESP32 board package installed (`esp32` by Espressif Systems,
  via Boards Manager)
- Two ESP32 dev boards (e.g. ESP32-DevKitC / NodeMCU-32S)
- One Arduino Uno
- 3x LEDs (green, yellow, red), 1x buzzer, 1x 16x2 I2C LCD (PCF8574 backpack, address 0x27)
- Breadboard, jumper wires, resistors (220Ω for LEDs)
- USB cables for all three boards

## 2. Flask Backend Setup

```bash
cd CyberShield/flask_server
python3 -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

Set environment variables (optional but recommended):

```bash
export CYBERSHIELD_API_TOKEN="your-long-random-token"
export CYBERSHIELD_SECRET_KEY="your-flask-secret-key"
# Optional alerting:
export TELEGRAM_BOT_TOKEN="..."
export TELEGRAM_CHAT_ID="..."
export SMTP_HOST="smtp.gmail.com"
export SMTP_PORT="587"
export SMTP_USER="you@gmail.com"
export SMTP_PASSWORD="app-password"
export ALERT_EMAIL_TO="soc-team@example.com"
```

Run the server:

```bash
python3 app.py
```

Open `http://localhost:5000` and log in with `admin` / `ChangeMe123!`.
**Change this password immediately** (see Settings page notes).

## 3. ESP32 #1 — WIDS Sensor

1. Open `esp32_wids/wids.ino` in Arduino IDE.
2. Install library: **ArduinoJson** (via Library Manager).
3. Edit the configuration block at the top:
   - `WIFI_SSID`, `WIFI_PASSWORD` — your home/lab WiFi
   - `SERVER_HOST` — the LAN IP of the machine running Flask
   - `API_TOKEN` — must match `CYBERSHIELD_API_TOKEN` on the server
4. Select board: **ESP32 Dev Module**, correct COM port.
5. Upload. Open Serial Monitor at 115200 baud to confirm scanning + POSTs.

## 4. ESP32 #2 — Honeypot Node

1. Open `esp32_honeypot/honeypot.ino`.
2. Install library: **ArduinoJson**.
3. Edit configuration:
   - `STA_SSID`, `STA_PASSWORD` — uplink WiFi to reach Flask
   - `AP_SSID` — the bait network name (default `IP_Camera_Setup`)
   - `SERVER_HOST`, `API_TOKEN` — same as above
4. Upload to the second ESP32. It will broadcast the honeypot AP and also
   connect to your real WiFi to forward logs.
5. From another device, join the `IP_Camera_Setup` network and browse to
   `http://192.168.4.1/` — you should see the fake login page, and the
   attempt should appear in the dashboard's Attack Logs page.

## 5. Arduino Uno — Alert Controller

1. Open `arduino_alert/alert.ino`.
2. Install library: **LiquidCrystal_I2C** (by Frank de Brabander, via Library Manager).
3. Wiring:
   - Green LED → pin 8 (+ 220Ω resistor to GND)
   - Yellow LED → pin 9
   - Red LED → pin 10
   - Buzzer → pin 11
   - LCD SDA → A4, LCD SCL → A5, VCC → 5V, GND → GND
4. Upload to the Arduino Uno.
5. On the **host PC** (the same machine running Flask, or any machine that
   can reach it), run the serial bridge:

```bash
cd CyberShield/flask_server
pip install pyserial requests
python3 serial_bridge.py --port COM5          # Windows example
python3 serial_bridge.py --port /dev/ttyUSB0  # Linux example
```

The bridge logs into the Flask API, polls `/api/threat-level` every 10
seconds, and forwards `LEVEL,SCORE,UNKNOWN,ATTACKS` to the Arduino over USB
serial, which then drives the LEDs/buzzer/LCD.

## 6. Verifying End-to-End

1. Flask running, dashboard reachable at `http://<server-ip>:5000`.
2. ESP32 #1 Serial Monitor shows periodic scan + POST logs; Device Monitor
   page in the dashboard populates with nearby networks.
3. Connect to the honeypot AP and visit its login page; the Attack Logs page
   updates and the threat gauge moves.
4. Add your own router's MAC to the Whitelist page; it should move from
   "Unknown" to "Trusted" on the Device Monitor page.
5. Arduino LEDs change color as the threat score crosses SAFE/WARNING/HIGH
   thresholds.

## 7. Common Issues

- **ESP32 won't connect to WiFi**: ESP32 only supports 2.4GHz networks, not 5GHz.
- **"unable to open database file"**: ensure the `database/` folder exists and
  the process has write permission; `app.py` creates it automatically on first run.
- **CORS/WebSocket errors in browser console**: confirm you're accessing the
  dashboard via the same host/port Flask is bound to, not through a proxy that
  strips WebSocket upgrade headers.
- **Arduino shows garbled LCD text**: double-check the I2C address (0x27 is
  common, but some backpacks use 0x3F) — scan with an I2C scanner sketch if unsure.
