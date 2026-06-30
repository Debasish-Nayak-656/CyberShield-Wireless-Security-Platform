# CyberShield API Documentation

Base URL (local development): `http://localhost:5000`

## Authentication

Two separate auth schemes are used:

| Caller | Scheme | Header |
|---|---|---|
| ESP32 devices (`/api/device`, `/api/attack`) | Static bearer token | `Authorization: Bearer <CYBERSHIELD_API_TOKEN>` |
| Dashboard / browser (everything else) | Session cookie | Set automatically after `/api/login` |

Set the device token via the `CYBERSHIELD_API_TOKEN` environment variable on the
server, and flash the matching value into `API_TOKEN` in both `wids.ino` and
`honeypot.ino`.

---

## Device Endpoints

### `POST /api/device`
Reported by ESP32 #1 (WIDS) for every network seen in a scan cycle.

**Auth:** device token

**Body:**
```json
{
  "mac_address": "AA:BB:CC:DD:EE:FF",
  "ssid": "HomeNetwork",
  "rssi": -52,
  "hidden_ssid": false,
  "rogue_ap": false,
  "channel": 6,
  "encryption": 3
}
```

**Response 201:**
```json
{ "status": "ok", "device": { "...": "..." } }
```

### `GET /api/devices`
List tracked devices. **Auth:** session.

Query params: `trusted` (`0`/`1`), `search` (matches MAC or SSID).

---

## Attack Endpoints

### `POST /api/attack`
Reported by ESP32 #2 (Honeypot) on every connection to the fake IoT service.

**Auth:** device token

**Body:**
```json
{
  "attacker_ip": "192.168.4.20",
  "endpoint": "/login",
  "user_agent": "curl/8.0",
  "timestamp": "2026-06-30T10:15:00Z"
}
```

**Response 201:**
```json
{ "status": "ok", "attack": { "...": "...", "attack_type": "credential_bruteforce_attempt" } }
```

### `GET /api/attacks`
List recent attacks. **Auth:** session. Query param: `limit` (default 200).

---

## Threat & Dashboard

### `GET /api/threat-level`
Returns the current computed score/level. **Auth:** session.
```json
{ "score": 35, "level": "WARNING", "unknown_devices": 2, "rogue_aps": 0, "hidden_ssids": 1, "recent_attacks": 1, "total_attacks": 7 }
```

### `GET /api/dashboard`
Aggregate summary used by the dashboard home cards. **Auth:** session.

---

## Whitelist Management

### `POST /api/add-whitelist`
**Auth:** session. Body: `{ "mac_address": "...", "label": "My laptop" }`

### `DELETE /api/remove-whitelist`
**Auth:** session. Body: `{ "mac_address": "..." }`

### `GET /api/whitelist`
List all whitelisted MACs. **Auth:** session.

---

## Analytics (Chart.js data sources)

All **Auth:** session.

- `GET /api/analytics/attacks-per-hour` — bar chart data, last 24h
- `GET /api/analytics/threat-trend` — line chart of score history
- `GET /api/analytics/unknown-devices-trend` — line chart of unknown device counts
- `GET /api/analytics/device-stats` — doughnut chart (trusted/unknown/rogue/hidden)

## Export

- `GET /api/export/csv` — downloads all attack logs as CSV. **Auth:** session.
- `GET /api/export/pdf` — downloads a one-page PDF threat summary. **Auth:** session.

## Auth Endpoints

- `POST /api/login` — `{ "username": "...", "password": "..." }` → sets session cookie
- `POST /api/logout` — clears session
- `GET /api/session` — `{ "logged_in": true, "username": "admin" }`

## Error Format

All errors return JSON: `{ "error": "human readable message" }` with an appropriate
HTTP status code (400 validation, 401 unauthorized, 404 not found, 429 rate limited,
500 server error).

## Rate Limiting

All device-token and login endpoints are limited to 120 requests/minute per source IP.
Exceeding this returns `429 Too Many Requests`.
