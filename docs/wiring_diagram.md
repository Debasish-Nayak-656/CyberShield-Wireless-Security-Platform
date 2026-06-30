# Wiring Diagrams

## Arduino Uno — Threat Alert Controller

```
                         ARDUINO UNO
                      ┌─────────────────┐
   Green LED  ───[220Ω]── D8           │
   Yellow LED ───[220Ω]── D9           │
   Red LED    ───[220Ω]── D10          │
   Buzzer (+) ──────────── D11          │
                      │                 │
   I2C LCD SDA ──────── A4              │
   I2C LCD SCL ──────── A5              │
   LCD VCC ──────────── 5V              │
   LCD GND ──────────── GND             │
   LED/Buzzer (-) ────── GND            │
                      └─────────────────┘
```

All LED cathodes and the buzzer's negative lead share a common GND rail with
the Arduino. Each LED anode passes through a 220Ω resistor before reaching
its digital pin. The 16x2 I2C LCD uses only 4 wires (VCC, GND, SDA, SCL)
thanks to the PCF8574 I2C backpack.

## ESP32 #1 — WIDS Sensor

No external components required for the base build — it runs purely on the
ESP32's onboard WiFi radio. USB power/data only.

Optional enhancement: an external antenna or a status LED on any free GPIO
(e.g. GPIO2, the onboard LED on most DevKitC boards) to indicate scan activity.

## ESP32 #2 — Honeypot Node

No external components required — also runs purely in software, broadcasting
both an Access Point (the bait network) and a Station connection (the uplink
to your real WiFi/Flask server) simultaneously. USB power/data only.

## Power Notes

- Each ESP32 draws up to ~500mA in bursts during WiFi scanning — use a quality
  USB cable/power source, not a weak hub port.
- The Arduino Uno + LCD + LEDs draw well under 200mA and can run off USB or a
  9V barrel adapter.
