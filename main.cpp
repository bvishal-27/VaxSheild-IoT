#include <Arduino.h>
#include <WiFi.h>
#include <HTTPClient.h>
#include <DHT.h>
#include <ArduinoJson.h>
#include <time.h>
#include "esp_system.h"
#include "mbedtls/base64.h"
#include <psa/crypto.h>
#include "config.h"

// ---------------------------------------------------------------------------
// ALARM LIMITS: edit these in config.h (these are only the defaults).
// Buzzer + LED turn ON and Box = OPENED when temperature OR humidity (if
// enabled) crosses outside its limits. Stops only when both are in range.
// ---------------------------------------------------------------------------
#ifndef TEMP_MIN_C
#define TEMP_MIN_C 27.0f
#endif
#ifndef TEMP_MAX_C
#define TEMP_MAX_C 35.0f
#endif
#ifndef HUM_MIN_PCT
#define HUM_MIN_PCT 35.0f
#endif
#ifndef HUM_MAX_PCT
#define HUM_MAX_PCT 60.0f
#endif
#ifndef HUM_ALARM_ENABLED
#define HUM_ALARM_ENABLED 1
#endif
#ifndef SEND_INTERVAL_MS
#define SEND_INTERVAL_MS 5000UL
#endif

// ---------------------------------------------------------------------------
// Detection settings with safe defaults (override in config.h if you want)
// ---------------------------------------------------------------------------
#ifndef ENABLE_LID_SENSOR
#define ENABLE_LID_SENSOR 0
#endif
#ifndef TREND_SAMPLES
#define TREND_SAMPLES 6
#endif
#ifndef OPEN_DETECT_TEMP_RISE_C
#define OPEN_DETECT_TEMP_RISE_C 1.0f
#endif
#ifndef OPEN_DETECT_HUM_DELTA
#define OPEN_DETECT_HUM_DELTA 6.0f
#endif
#ifndef LID_OPEN_CM
#define LID_OPEN_CM 7.0f
#endif
#ifndef LID_HYSTERESIS_CM
#define LID_HYSTERESIS_CM 1.0f
#endif
#define RESET_BUTTON_PIN 0

DHT dht(DHT_PIN, DHT_TYPE);

unsigned long lastCycle     = 0;
unsigned long lastWifiTry   = 0;
unsigned long lastBeep      = 0;
unsigned long lastBtnReset  = 0;
unsigned long lastNtpRetry  = 0;
bool alertActive = false;
bool buzzerOn    = false;
unsigned long wifiDownSince = 0;
int postFailures = 0;

// ==================== INSTANT RANGE & LID CHECK ====================
#define HIST_N (TREND_SAMPLES + 1)
float histT[HIST_N];
float histH[HIST_N];
int   histCount = 0;

void resetDetector() {
  histCount = 0;
  alertActive = false;
  buzzerOn = false;
  digitalWrite(LED_PIN, LOW);
  digitalWrite(BUZZER_PIN, LOW);
}

bool checkTrendSpike(float t, float h) {
  for (int i = 0; i < HIST_N - 1; i++) {
    histT[i] = histT[i + 1];
    histH[i] = histH[i + 1];
  }
  histT[HIST_N - 1] = t;
  histH[HIST_N - 1] = h;
  if (histCount < HIST_N) {
    histCount++;
    return false;
  }
  float dT = t - histT[0];
  float dH = h - histH[0];
  return (dT >= OPEN_DETECT_TEMP_RISE_C || fabsf(dH) >= OPEN_DETECT_HUM_DELTA);
}

// ==================== OPTIONAL ULTRASONIC ====================
#if ENABLE_LID_SENSOR
bool lidOpenState = false;

bool updateLidState(float d) {
  if (lidOpenState) lidOpenState = (d > LID_OPEN_CM - LID_HYSTERESIS_CM);
  else              lidOpenState = (d > LID_OPEN_CM + LID_HYSTERESIS_CM);
  return lidOpenState;
}

static float pingOnce() {
  digitalWrite(TRIG_PIN, LOW);
  delayMicroseconds(3);
  digitalWrite(TRIG_PIN, HIGH);
  delayMicroseconds(10);
  digitalWrite(TRIG_PIN, LOW);
  long duration = pulseIn(ECHO_PIN, HIGH, 30000);
  if (duration == 0) return -1.0f;
  return (duration * 0.0343f) / 2.0f;
}

float readDistanceCm() {
  float v[5];
  int n = 0;
  for (int i = 0; i < 5; i++) {
    float d = pingOnce();
    if (d > 0) v[n++] = d;
    delay(30);
  }
  if (n == 0) return 999.0f;
  for (int i = 1; i < n; i++) {
    float key = v[i];
    int j = i - 1;
    while (j >= 0 && v[j] > key) { v[j + 1] = v[j]; j--; }
    v[j + 1] = key;
  }
  return v[n / 2];
}
#endif

// ==================== DHT11 with retries ====================
bool readDHT(float &t, float &h) {
  for (int attempt = 0; attempt < 3; attempt++) {
    t = dht.readTemperature();
    h = dht.readHumidity();
    if (!isnan(t) && !isnan(h) && h >= 0.0f && h <= 100.0f && t > -40.0f && t < 85.0f) {
      return true;
    }
    delay(1200);
  }
  return false;
}

// ==================== ALARM (non-blocking, immediate stop) ====================
void serviceAlarm() {
  if (!alertActive) {
    digitalWrite(LED_PIN, LOW);
    digitalWrite(BUZZER_PIN, LOW);
    buzzerOn = false;
    return;
  }
  digitalWrite(LED_PIN, HIGH);
  unsigned long now = millis();
  unsigned long period = buzzerOn ? 250 : 750;
  if (now - lastBeep >= period) {
    buzzerOn = !buzzerOn;
    digitalWrite(BUZZER_PIN, buzzerOn ? HIGH : LOW);
    lastBeep = now;
  }
}

// ==================== AES-128-CBC + HMAC-SHA256 + Base64 ====================
bool encryptPayload(const String &plain, String &out) {
  size_t inLen  = plain.length();
  size_t pad    = 16 - (inLen % 16);
  size_t padded = inLen + pad;
  size_t total  = 16 + padded + 32;

  uint8_t *in  = (uint8_t *)malloc(padded);
  uint8_t *buf = (uint8_t *)malloc(total);
  size_t b64Cap = ((total + 2) / 3) * 4 + 1;
  char *b64 = (char *)malloc(b64Cap);
  if (!in || !buf || !b64) { free(in); free(buf); free(b64); return false; }

  esp_fill_random(buf, 16);
  memcpy(in, plain.c_str(), inLen);
  memset(in + inLen, (int)pad, pad);

  bool ok = (psa_crypto_init() == PSA_SUCCESS);
  psa_key_id_t aesKey = 0;
  psa_key_id_t hmacKey = 0;

  if (ok) {
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attributes, PSA_KEY_TYPE_AES);
    psa_set_key_bits(&attributes, 128);
    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_ENCRYPT);
    psa_set_key_algorithm(&attributes, PSA_ALG_CBC_NO_PADDING);
    ok = (psa_import_key(&attributes, (const uint8_t *)AES_KEY_STR, 16, &aesKey) == PSA_SUCCESS);
    psa_reset_key_attributes(&attributes);
  }

  if (ok) {
    psa_cipher_operation_t operation = PSA_CIPHER_OPERATION_INIT;
    bool setup = (psa_cipher_encrypt_setup(&operation, aesKey, PSA_ALG_CBC_NO_PADDING) == PSA_SUCCESS);
    size_t encryptedLength = 0;
    size_t finalLength = 0;
    ok = setup &&
         (psa_cipher_set_iv(&operation, buf, 16) == PSA_SUCCESS) &&
         (psa_cipher_update(&operation, in, padded, buf + 16, padded, &encryptedLength) == PSA_SUCCESS) &&
         (encryptedLength == padded) &&
         (psa_cipher_finish(&operation, buf + 16 + encryptedLength,
                            total - 16 - encryptedLength, &finalLength) == PSA_SUCCESS) &&
         (finalLength == 0);
    if (!ok && setup) psa_cipher_abort(&operation);
  }

  if (ok) {
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attributes, PSA_KEY_TYPE_HMAC);
    psa_set_key_bits(&attributes, strlen(HMAC_KEY_STR) * 8);
    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_SIGN_MESSAGE);
    psa_set_key_algorithm(&attributes, PSA_ALG_HMAC(PSA_ALG_SHA_256));
    ok = (psa_import_key(&attributes, (const uint8_t *)HMAC_KEY_STR,
                         strlen(HMAC_KEY_STR), &hmacKey) == PSA_SUCCESS);
    psa_reset_key_attributes(&attributes);
  }

  if (ok) {
    size_t macLength = 0;
    ok = (psa_mac_compute(hmacKey, PSA_ALG_HMAC(PSA_ALG_SHA_256), buf,
                          16 + padded, buf + 16 + padded, 32, &macLength) == PSA_SUCCESS) &&
         (macLength == 32);
  }

  if (aesKey != 0) psa_destroy_key(aesKey);
  if (hmacKey != 0) psa_destroy_key(hmacKey);

  size_t olen = 0;
  if (ok) ok = (mbedtls_base64_encode((uint8_t *)b64, b64Cap, &olen, buf, total) == 0);
  if (ok) { b64[olen] = '\0'; out = String(b64); }

  free(in); free(buf); free(b64);
  return ok;
}

// ==================== WIFI ====================
bool connectWiFi(unsigned long timeoutMs) {
  if (WiFi.status() == WL_CONNECTED) return true;
  WiFi.mode(WIFI_STA);
  WiFi.setSleep(false);
  WiFi.begin(WIFI_SSID, WIFI_PASS);
  Serial.print("Connecting to Wi-Fi");
  unsigned long start = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - start < timeoutMs) {
    delay(500);
    Serial.print(".");
  }
  if (WiFi.status() == WL_CONNECTED) {
    Serial.println("\nWi-Fi connected. ESP32 IP: " + WiFi.localIP().toString());
    return true;
  }
  Serial.println("\nWi-Fi FAILED. Check SSID/password and that it is a 2.4 GHz network.");
  return false;
}

void waitForTime() {
  configTime(0, 0, "pool.ntp.org", "time.google.com", "time.nist.gov");
  lastNtpRetry = millis();
  unsigned long start = millis();
  while (time(nullptr) < 1700000000 && millis() - start < 10000) delay(250);
  Serial.println(time(nullptr) > 1700000000 ? "Time synced (NTP)." : "NTP not synced; server time will be used.");
}

// ==================== SETUP ====================
void setup() {
  Serial.begin(115200);
  delay(500);
  Serial.println("\n--- VaxShield ESP32 node booting ---");
  Serial.printf("Alarm limits: temp %.1f-%.1f C | humidity %.0f-%.0f %% (%s)\n",
                TEMP_MIN_C, TEMP_MAX_C, HUM_MIN_PCT, HUM_MAX_PCT,
                HUM_ALARM_ENABLED ? "humidity alarm ON" : "humidity alarm OFF");

  pinMode(BUZZER_PIN, OUTPUT);
  pinMode(LED_PIN, OUTPUT);
  pinMode(RESET_BUTTON_PIN, INPUT_PULLUP);
  digitalWrite(BUZZER_PIN, LOW);
  digitalWrite(LED_PIN, LOW);
#if ENABLE_LID_SENSOR
  pinMode(TRIG_PIN, OUTPUT);
  pinMode(ECHO_PIN, INPUT);
  digitalWrite(TRIG_PIN, LOW);
#endif

  digitalWrite(LED_PIN, HIGH);
  digitalWrite(BUZZER_PIN, HIGH);
  delay(150);
  digitalWrite(BUZZER_PIN, LOW);
  digitalWrite(LED_PIN, LOW);

  dht.begin();
  WiFi.persistent(false);
  WiFi.setAutoReconnect(true);
  if (connectWiFi(20000)) waitForTime();
}

// ==================== LOOP ====================
void loop() {
  serviceAlarm();

  unsigned long now = millis();
  if (digitalRead(RESET_BUTTON_PIN) == LOW && now - lastBtnReset > 400) {
    lastBtnReset = now;
    resetDetector();
    Serial.println("[INFO] Detector and alarm cleared by button.");
  }

  if (WiFi.status() != WL_CONNECTED) {
    if (wifiDownSince == 0) wifiDownSince = now;
    if (now - lastWifiTry > 10000) {
      lastWifiTry = now;
      WiFi.disconnect();
      connectWiFi(8000);
    }
    if (wifiDownSince != 0 && now - wifiDownSince > 90000UL) {
      Serial.println("[WARN] Wi-Fi down for 90 s. Restarting ESP32...");
      delay(200);
      ESP.restart();
    }
  } else {
    wifiDownSince = 0;
  }

  if (now - lastCycle < SEND_INTERVAL_MS) return;
  lastCycle = now;

  float temperature = 0, humidity = 0;
  if (!readDHT(temperature, humidity)) {
    Serial.println("[ERROR] DHT11 read failed. Check DATA wire on GPIO4, 3V3 and GND.");
    return;
  }
  temperature = roundf(temperature * 10.0f) / 10.0f;
  humidity    = roundf(humidity * 10.0f) / 10.0f;

  bool tempOutOfRange = (temperature < TEMP_MIN_C || temperature > TEMP_MAX_C);
  bool humOutOfRange  = HUM_ALARM_ENABLED && (humidity < HUM_MIN_PCT || humidity > HUM_MAX_PCT);
  bool anyOutOfRange  = (tempOutOfRange || humOutOfRange);

  bool trendSpike = checkTrendSpike(temperature, humidity);
  bool sensorOpen = false;
#if ENABLE_LID_SENSOR
  float distanceCm = readDistanceCm();
  sensorOpen = updateLidState(distanceCm);
#endif

  // Any breach (temp OR hum) -> OPENED (1) + alarm ON.
  // Only CLOSED (0) + alarm OFF when BOTH are within limits (and no sensor/trend open).
  bool boxOpened = anyOutOfRange;
  alertActive = anyOutOfRange;

  if (!alertActive) {
    digitalWrite(LED_PIN, LOW);
    digitalWrite(BUZZER_PIN, LOW);
    buzzerOn = false;
  }

  Serial.printf("Temp: %.1f C (%s) | Hum: %.1f %% (%s) | Box: %s | Alert: %s\n",
                temperature, tempOutOfRange ? "OUT" : "OK",
                humidity, humOutOfRange ? "OUT" : "OK",
                boxOpened ? "OPENED" : "CLOSED",
                alertActive ? "YES" : "NO");

  if (WiFi.status() != WL_CONNECTED) {
    Serial.println("[WARN] No Wi-Fi; reading not sent.");
    return;
  }

  time_t epochNow = time(nullptr);
  if (epochNow < 1700000000) {
    Serial.printf("[WARN] NTP not synced yet (ts=%ld); skipping POST.\n", (long)epochNow);
    if (now - lastNtpRetry >= 15000UL) {
      lastNtpRetry = now;
      configTime(0, 0, "pool.ntp.org", "time.google.com", "time.nist.gov");
    }
    return;
  }

  JsonDocument doc;
  doc["device"] = DEVICE_ID;
  doc["ts"]     = (uint32_t)epochNow;
  doc["temp"]   = temperature;
  doc["hum"]    = humidity;
  doc["lid"]    = boxOpened ? 1 : 0;
  String json;
  serializeJson(doc, json);

  String body;
  if (!encryptPayload(json, body)) {
    Serial.println("[ERROR] Encryption failed.");
    return;
  }

  String url = String("http://") + SERVER_HOST + ":" + SERVER_PORT + "/api/ingest";
  HTTPClient http;
  http.setTimeout(4000);
  http.begin(url);
  http.addHeader("Content-Type", "text/plain");
  http.addHeader("X-Device-Key", DEVICE_KEY);
  int code = http.POST(body);
  if (code > 0) {
    postFailures = 0;
    Serial.printf("Server HTTP %d: %s\n", code, http.getString().c_str());
  } else {
    postFailures++;
    Serial.printf("HTTP POST failed (%d): %s  (is app.py running? is SERVER_HOST correct? firewall?)\n",
                  postFailures, http.errorToString(code).c_str());
    if (postFailures >= 3) {
      Serial.println("[WARN] 3 failed posts in a row. Resetting Wi-Fi connection.");
      postFailures = 0;
      WiFi.disconnect();
    }
  }
  http.end();
}