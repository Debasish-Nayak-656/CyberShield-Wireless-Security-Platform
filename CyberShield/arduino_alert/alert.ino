/*
 * ============================================================
 *  CyberShield Wireless Security Platform
 *  Arduino Uno - Threat Alert Controller
 * ============================================================
 *  Receives threat level data over Serial (from a host PC/Python
 *  bridge script, see serial_bridge.py) and drives:
 *   - Green LED  = SAFE
 *   - Yellow LED = WARNING
 *   - Red LED    = HIGH THREAT
 *   - Buzzer for HIGH THREAT
 *   - 16x2 LCD (I2C) showing threat level, unknown device count,
 *     and attack count
 *
 *  Serial Protocol (from PC, 9600 baud, newline terminated):
 *     <LEVEL>,<SCORE>,<UNKNOWN_DEVICES>,<ATTACKS>
 *  Example:
 *     WARNING,35,2,1
 *     SAFE,5,0,0
 *     HIGH,72,5,9
 * ============================================================
 */

#include <Wire.h>
#include <LiquidCrystal_I2C.h>

// ---------------- PIN MAPPING ----------------
#define PIN_LED_GREEN   8
#define PIN_LED_YELLOW  9
#define PIN_LED_RED     10
#define PIN_BUZZER      11

// LCD: I2C address 0x27 (common default), 16 columns x 2 rows
LiquidCrystal_I2C lcd(0x27, 16, 2);

// ---------------- STATE ----------------
String inputBuffer = "";
String currentLevel = "SAFE";
int currentScore = 0;
int unknownDevices = 0;
int totalAttacks = 0;

unsigned long lastBuzzTime = 0;
bool buzzerState = false;

void setup() {
  Serial.begin(9600);

  pinMode(PIN_LED_GREEN, OUTPUT);
  pinMode(PIN_LED_YELLOW, OUTPUT);
  pinMode(PIN_LED_RED, OUTPUT);
  pinMode(PIN_BUZZER, OUTPUT);

  digitalWrite(PIN_LED_GREEN, LOW);
  digitalWrite(PIN_LED_YELLOW, LOW);
  digitalWrite(PIN_LED_RED, LOW);
  digitalWrite(PIN_BUZZER, LOW);

  lcd.init();
  lcd.backlight();
  lcd.setCursor(0, 0);
  lcd.print("CyberShield SOC");
  lcd.setCursor(0, 1);
  lcd.print("Initializing...");
  delay(1500);
  lcd.clear();

  setLevel("SAFE");
  updateDisplay();

  Serial.println("[ALERT] Arduino Threat Controller ready.");
}

void loop() {
  readSerialData();

  // Non-blocking buzzer pulse for HIGH THREAT
  if (currentLevel == "HIGH") {
    if (millis() - lastBuzzTime > 400) {
      lastBuzzTime = millis();
      buzzerState = !buzzerState;
      digitalWrite(PIN_BUZZER, buzzerState ? HIGH : LOW);
    }
  } else {
    digitalWrite(PIN_BUZZER, LOW);
  }
}

// ---------------- SERIAL PARSING ----------------
void readSerialData() {
  while (Serial.available() > 0) {
    char c = Serial.read();
    if (c == '\n') {
      parseAndApply(inputBuffer);
      inputBuffer = "";
    } else if (c != '\r') {
      inputBuffer += c;
    }
  }
}

void parseAndApply(String line) {
  line.trim();
  if (line.length() == 0) return;

  // Format: LEVEL,SCORE,UNKNOWN,ATTACKS
  int c1 = line.indexOf(',');
  int c2 = line.indexOf(',', c1 + 1);
  int c3 = line.indexOf(',', c2 + 1);

  if (c1 == -1 || c2 == -1 || c3 == -1) {
    Serial.println("[ALERT] Malformed serial line, ignored.");
    return;
  }

  String level = line.substring(0, c1);
  int score    = line.substring(c1 + 1, c2).toInt();
  int unknown  = line.substring(c2 + 1, c3).toInt();
  int attacks  = line.substring(c3 + 1).toInt();

  currentScore = score;
  unknownDevices = unknown;
  totalAttacks = attacks;

  setLevel(level);
  updateDisplay();

  Serial.print("[ALERT] Applied -> Level: ");
  Serial.print(level);
  Serial.print(" Score: ");
  Serial.println(score);
}

// ---------------- LED / LEVEL LOGIC ----------------
void setLevel(String level) {
  currentLevel = level;

  digitalWrite(PIN_LED_GREEN, LOW);
  digitalWrite(PIN_LED_YELLOW, LOW);
  digitalWrite(PIN_LED_RED, LOW);

  if (level == "SAFE") {
    digitalWrite(PIN_LED_GREEN, HIGH);
  } else if (level == "WARNING") {
    digitalWrite(PIN_LED_YELLOW, HIGH);
  } else if (level == "HIGH") {
    digitalWrite(PIN_LED_RED, HIGH);
  } else {
    // Unknown level label, default to green to avoid false alarm
    digitalWrite(PIN_LED_GREEN, HIGH);
  }
}

// ---------------- LCD DISPLAY ----------------
void updateDisplay() {
  lcd.clear();

  lcd.setCursor(0, 0);
  lcd.print("Threat:");
  lcd.print(currentLevel);

  lcd.setCursor(0, 1);
  lcd.print("U:");
  lcd.print(unknownDevices);
  lcd.print(" A:");
  lcd.print(totalAttacks);
  lcd.print(" S:");
  lcd.print(currentScore);
}
