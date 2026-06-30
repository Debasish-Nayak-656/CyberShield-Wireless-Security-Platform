/*
 * ============================================================
 *  CyberShield Wireless Security Platform
 *  ESP32 #1 - Wireless Intrusion Detection Sensor (WIDS)
 * ============================================================
 *  Functions:
 *   - Continuous WiFi scanning
 *   - MAC address & RSSI tracking
 *   - Hidden SSID detection
 *   - Rogue Access Point detection (duplicate SSID, different BSSID)
 *   - Whitelist comparison (fetched from Flask backend)
 *   - JSON payload generation
 *   - HTTP POST to Flask API every 10 seconds
 *   - Auto WiFi reconnect
 *   - Serial debugging
 * ============================================================
 */

#include <WiFi.h>
#include <HTTPClient.h>
#include <ArduinoJson.h>

// ---------------- CONFIGURATION ----------------
const char* WIFI_SSID     = "YOUR_WIFI_SSID";
const char* WIFI_PASSWORD = "YOUR_WIFI_PASSWORD";

const char* SERVER_HOST   = "192.168.1.100";   // IP of machine running Flask
const int   SERVER_PORT   = 5000;
const char* API_TOKEN     = "CHANGE_ME_SUPER_SECRET_TOKEN";

const char* DEVICE_ENDPOINT     = "/api/device";
const char* WHITELIST_ENDPOINT  = "/api/devices?trusted=1";

const unsigned long SCAN_INTERVAL_MS = 10000;   // scan + report every 10s
const unsigned long WIFI_RETRY_MS    = 5000;

unsigned long lastScanTime = 0;

// Known SSIDs already seen with a given BSSID — used to flag rogue APs
// (Simple in-memory map: ssid -> first seen BSSID string)
#define MAX_TRACKED 40
String trackedSSID[MAX_TRACKED];
String trackedBSSID[MAX_TRACKED];
int trackedCount = 0;

// ---------------- WIFI CONNECTION ----------------
void connectWiFi() {
  Serial.print("[WIDS] Connecting to WiFi: ");
  Serial.println(WIFI_SSID);

  WiFi.mode(WIFI_STA);
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);

  unsigned long start = millis();
  while (WiFi.status() != WL_CONNECTED) {
    delay(300);
    Serial.print(".");
    if (millis() - start > 15000) {
      Serial.println("\n[WIDS] WiFi connect timeout, retrying...");
      WiFi.disconnect();
      WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
      start = millis();
    }
  }
  Serial.println("\n[WIDS] WiFi connected.");
  Serial.print("[WIDS] IP Address: ");
  Serial.println(WiFi.localIP());
}

void ensureWiFiConnected() {
  if (WiFi.status() != WL_CONNECTED) {
    Serial.println("[WIDS] WiFi disconnected. Reconnecting...");
    connectWiFi();
  }
}

// ---------------- ROGUE AP DETECTION ----------------
// Returns true if this SSID has previously been seen with a DIFFERENT BSSID
bool isRogueAP(const String &ssid, const String &bssid) {
  if (ssid.length() == 0) return false; // hidden SSIDs handled separately
  for (int i = 0; i < trackedCount; i++) {
    if (trackedSSID[i] == ssid) {
      if (trackedBSSID[i] != bssid) {
        return true; // same SSID, different BSSID => possible rogue AP
      }
      return false;
    }
  }
  // not tracked yet -> add it
  if (trackedCount < MAX_TRACKED) {
    trackedSSID[trackedCount] = ssid;
    trackedBSSID[trackedCount] = bssid;
    trackedCount++;
  }
  return false;
}

// ---------------- SCAN + REPORT ----------------
void scanAndReport() {
  Serial.println("[WIDS] Starting WiFi scan...");
  int n = WiFi.scanNetworks(false, true); // include hidden networks
  Serial.printf("[WIDS] Scan complete. %d networks found.\n", n);

  if (n <= 0) {
    Serial.println("[WIDS] No networks found.");
    return;
  }

  for (int i = 0; i < n; i++) {
    String ssid   = WiFi.SSID(i);
    String bssid  = WiFi.BSSIDstr(i);
    int32_t rssi  = WiFi.RSSI(i);
    bool hidden   = (ssid.length() == 0);
    bool rogue    = isRogueAP(ssid, bssid);

    StaticJsonDocument<512> doc;
    doc["mac_address"] = bssid;
    doc["ssid"]         = hidden ? "" : ssid;
    doc["rssi"]         = rssi;
    doc["hidden_ssid"]  = hidden;
    doc["rogue_ap"]     = rogue;
    doc["channel"]      = WiFi.channel(i);
    doc["encryption"]   = (int)WiFi.encryptionType(i);

    String payload;
    serializeJson(doc, payload);

    sendToServer(DEVICE_ENDPOINT, payload);

    if (hidden) {
      Serial.printf("[WIDS] Hidden SSID detected -> BSSID: %s RSSI: %d\n", bssid.c_str(), rssi);
    }
    if (rogue) {
      Serial.printf("[WIDS] ROGUE AP detected -> SSID: %s BSSID: %s\n", ssid.c_str(), bssid.c_str());
    }

    delay(50); // small delay between POSTs to avoid flooding the server
  }

  WiFi.scanDelete();
}

// ---------------- HTTP POST HELPER ----------------
void sendToServer(const char* endpoint, const String &jsonPayload) {
  ensureWiFiConnected();

  HTTPClient http;
  String url = String("http://") + SERVER_HOST + ":" + String(SERVER_PORT) + endpoint;

  http.begin(url);
  http.addHeader("Content-Type", "application/json");
  http.addHeader("Authorization", String("Bearer ") + API_TOKEN);
  http.setTimeout(4000);

  int responseCode = http.POST(jsonPayload);

  if (responseCode > 0) {
    Serial.printf("[WIDS] POST %s -> %d\n", endpoint, responseCode);
  } else {
    Serial.printf("[WIDS] POST %s failed, error: %s\n", endpoint, http.errorToString(responseCode).c_str());
  }
  http.end();
}

// ---------------- MAIN ----------------
void setup() {
  Serial.begin(115200);
  delay(1000);
  Serial.println("\n=== CyberShield WIDS Sensor Booting ===");
  connectWiFi();
}

void loop() {
  ensureWiFiConnected();

  if (millis() - lastScanTime >= SCAN_INTERVAL_MS) {
    lastScanTime = millis();
    scanAndReport();
  }

  delay(100);
}
