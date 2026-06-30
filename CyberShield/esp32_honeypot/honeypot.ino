/*
 * ============================================================
 *  CyberShield Wireless Security Platform
 *  ESP32 #2 - IoT Honeypot Node
 * ============================================================
 *  Functions:
 *   - Runs as a WiFi Access Point AND station (dual mode)
 *   - Hosts a fake "vulnerable" IoT admin login page
 *   - Simulates an insecure IoT camera/admin service
 *   - Logs every connection attempt:
 *       source IP, timestamp, endpoint, user-agent
 *   - Forwards captured attack logs to Flask backend as JSON
 * ============================================================
 */

#include <WiFi.h>
#include <WebServer.h>
#include <HTTPClient.h>
#include <ArduinoJson.h>
#include <time.h>

// ---------------- CONFIGURATION ----------------
// Station mode credentials (to reach the Flask server on the LAN)
const char* STA_SSID     = "YOUR_WIFI_SSID";
const char* STA_PASSWORD = "YOUR_WIFI_PASSWORD";

// Honeypot Access Point identity (the "bait" network)
const char* AP_SSID      = "IP_Camera_Setup";   // intentionally looks vulnerable
const char* AP_PASSWORD  = "";                  // open network = more bait

const char* SERVER_HOST  = "192.168.1.100";
const int   SERVER_PORT  = 5000;
const char* API_TOKEN    = "CHANGE_ME_SUPER_SECRET_TOKEN";
const char* ATTACK_ENDPOINT = "/api/attack";

WebServer server(80);

// ---------------- NTP TIME (for accurate timestamps) ----------------
void setupTime() {
  configTime(0, 0, "pool.ntp.org", "time.nist.gov");
}

String getISOTimestamp() {
  time_t now = time(nullptr);
  if (now < 100000) {
    // NTP not yet synced, fall back to millis-based relative time
    return "uptime_" + String(millis());
  }
  struct tm timeinfo;
  gmtime_r(&now, &timeinfo);
  char buf[32];
  strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &timeinfo);
  return String(buf);
}

// ---------------- LOGGING / REPORTING ----------------
void logAttack(const String &endpoint) {
  String clientIP = server.client().remoteIP().toString();
  String userAgent = server.header("User-Agent");
  if (userAgent.length() == 0) userAgent = "unknown";

  Serial.printf("[HONEYPOT] Hit from %s on %s (UA: %s)\n",
                clientIP.c_str(), endpoint.c_str(), userAgent.c_str());

  StaticJsonDocument<512> doc;
  doc["attacker_ip"] = clientIP;
  doc["endpoint"]    = endpoint;
  doc["user_agent"]  = userAgent;
  doc["timestamp"]   = getISOTimestamp();

  String payload;
  serializeJson(doc, payload);
  forwardToServer(payload);
}

void forwardToServer(const String &jsonPayload) {
  if (WiFi.status() != WL_CONNECTED) {
    Serial.println("[HONEYPOT] STA WiFi not connected, cannot forward log.");
    return;
  }

  HTTPClient http;
  String url = String("http://") + SERVER_HOST + ":" + String(SERVER_PORT) + ATTACK_ENDPOINT;

  http.begin(url);
  http.addHeader("Content-Type", "application/json");
  http.addHeader("Authorization", String("Bearer ") + API_TOKEN);
  http.setTimeout(4000);

  int code = http.POST(jsonPayload);
  Serial.printf("[HONEYPOT] Forwarded attack log -> HTTP %d\n", code);
  http.end();
}

// ---------------- FAKE IOT DEVICE PAGES ----------------
const char* FAKE_LOGIN_PAGE = R"HTML(
<!DOCTYPE html>
<html>
<head>
  <title>IP Camera - Admin Login</title>
  <style>
    body { font-family: Arial, sans-serif; background:#1a1a1a; color:#eee; display:flex; justify-content:center; align-items:center; height:100vh; margin:0;}
    .box { background:#2b2b2b; padding:30px 40px; border-radius:8px; box-shadow:0 0 20px rgba(0,0,0,0.5); }
    h2 { margin-top:0; color:#4caf50;}
    input { width:100%; padding:8px; margin:6px 0; border-radius:4px; border:1px solid #555; background:#1a1a1a; color:#fff;}
    button { width:100%; padding:10px; background:#4caf50; border:none; border-radius:4px; color:#fff; cursor:pointer; margin-top:10px;}
  </style>
</head>
<body>
  <div class="box">
    <h2>IP Camera Web Admin</h2>
    <p>Model: HD-IPCam-2000 | Firmware v1.2.3</p>
    <form action="/login" method="POST">
      <input type="text" name="username" placeholder="Username (default: admin)">
      <input type="password" name="password" placeholder="Password (default: admin)">
      <button type="submit">Login</button>
    </form>
  </div>
</body>
</html>
)HTML";

void handleRoot() {
  logAttack("/");
  server.send(200, "text/html", FAKE_LOGIN_PAGE);
}

void handleLogin() {
  logAttack("/login");
  // Always "fail" to keep the attacker engaged / trying credentials
  String resp = "<html><body style='font-family:Arial;background:#1a1a1a;color:#f44336;text-align:center;padding-top:100px;'>"
                "<h2>Invalid username or password</h2></body></html>";
  server.send(401, "text/html", resp);
}

void handleAdminCgi() {
  // Mimics a common vulnerable CGI endpoint scanners probe for
  logAttack("/cgi-bin/admin.cgi");
  server.send(403, "text/plain", "Forbidden");
}

void handleConfigBak() {
  // Mimics exposed backup config files attackers search for
  logAttack("/config.bak");
  server.send(404, "text/plain", "Not Found");
}

void handleNotFound() {
  logAttack(server.uri());
  server.send(404, "text/plain", "404 Not Found");
}

// ---------------- MAIN ----------------
void setup() {
  Serial.begin(115200);
  delay(1000);
  Serial.println("\n=== CyberShield Honeypot Node Booting ===");

  // Start AP (the bait network) + STA (uplink to Flask) simultaneously
  WiFi.mode(WIFI_AP_STA);
  WiFi.softAP(AP_SSID, AP_PASSWORD);
  Serial.print("[HONEYPOT] AP started. IP: ");
  Serial.println(WiFi.softAPIP());

  WiFi.begin(STA_SSID, STA_PASSWORD);
  Serial.print("[HONEYPOT] Connecting STA to uplink WiFi");
  unsigned long start = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - start < 15000) {
    delay(300);
    Serial.print(".");
  }
  Serial.println();
  if (WiFi.status() == WL_CONNECTED) {
    Serial.print("[HONEYPOT] STA connected. IP: ");
    Serial.println(WiFi.localIP());
  } else {
    Serial.println("[HONEYPOT] STA connection failed (will retry in loop).");
  }

  setupTime();

  server.on("/", HTTP_GET, handleRoot);
  server.on("/login", HTTP_POST, handleLogin);
  server.on("/cgi-bin/admin.cgi", HTTP_GET, handleAdminCgi);
  server.on("/config.bak", HTTP_GET, handleConfigBak);
  server.onNotFound(handleNotFound);

  server.begin();
  Serial.println("[HONEYPOT] Fake web server started on port 80.");
}

void loop() {
  server.handleClient();

  // periodically retry STA connection if it dropped
  static unsigned long lastCheck = 0;
  if (millis() - lastCheck > 10000) {
    lastCheck = millis();
    if (WiFi.status() != WL_CONNECTED) {
      WiFi.begin(STA_SSID, STA_PASSWORD);
    }
  }
}
