"""
CyberShield Wireless Security Platform
Serial Bridge: Flask Backend <-> Arduino Uno Threat Alert Controller

Polls the Flask /api/threat-level endpoint and forwards the current
threat level to the Arduino over a USB serial connection, using the
protocol:

    <LEVEL>,<SCORE>,<UNKNOWN_DEVICES>,<ATTACKS>\n

Run with:
    python serial_bridge.py --port COM5          (Windows)
    python serial_bridge.py --port /dev/ttyUSB0  (Linux/Mac)

Requires the admin session cookie since /api/threat-level is login-protected.
Set CYBERSHIELD_USERNAME / CYBERSHIELD_PASSWORD env vars, or edit below.
"""

import os
import time
import argparse
import requests
import serial

DEFAULT_SERVER = "http://localhost:5000"
DEFAULT_BAUD = 9600
POLL_INTERVAL_SECONDS = 10

USERNAME = os.environ.get("CYBERSHIELD_USERNAME", "admin")
PASSWORD = os.environ.get("CYBERSHIELD_PASSWORD", "ChangeMe123!")


def login(session: requests.Session, server: str):
    resp = session.post(f"{server}/api/login", json={"username": USERNAME, "password": PASSWORD})
    resp.raise_for_status()
    print("[BRIDGE] Authenticated with Flask backend.")


def fetch_threat_level(session: requests.Session, server: str):
    resp = session.get(f"{server}/api/threat-level")
    resp.raise_for_status()
    return resp.json()


def main():
    parser = argparse.ArgumentParser(description="CyberShield Serial Bridge")
    parser.add_argument("--port", required=True, help="Serial port, e.g. COM5 or /dev/ttyUSB0")
    parser.add_argument("--baud", type=int, default=DEFAULT_BAUD)
    parser.add_argument("--server", default=DEFAULT_SERVER)
    parser.add_argument("--interval", type=int, default=POLL_INTERVAL_SECONDS)
    args = parser.parse_args()

    print(f"[BRIDGE] Opening serial port {args.port} @ {args.baud} baud...")
    ser = serial.Serial(args.port, args.baud, timeout=2)
    time.sleep(2)  # allow Arduino to reset after serial connect

    session = requests.Session()
    login(session, args.server)

    print("[BRIDGE] Starting poll loop. Press Ctrl+C to stop.")
    try:
        while True:
            try:
                data = fetch_threat_level(session, args.server)
                level = data.get("level", "SAFE")
                score = data.get("score", 0)
                unknown = data.get("unknown_devices", 0)
                attacks = data.get("recent_attacks", 0)

                line = f"{level},{score},{unknown},{attacks}\n"
                ser.write(line.encode("utf-8"))
                print(f"[BRIDGE] Sent -> {line.strip()}")

                # echo back anything the Arduino prints for visibility
                while ser.in_waiting:
                    print("[ARDUINO]", ser.readline().decode(errors="ignore").strip())

            except requests.RequestException as e:
                print(f"[BRIDGE] HTTP error: {e}")
            except serial.SerialException as e:
                print(f"[BRIDGE] Serial error: {e}")

            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\n[BRIDGE] Stopped by user.")
    finally:
        ser.close()


if __name__ == "__main__":
    main()
