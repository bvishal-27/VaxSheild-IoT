#pragma once

// ===================== EDIT THESE 3 LINES FIRST =====================
#define WIFI_SSID     "bv"
#define WIFI_PASS     "bvbvbvbv"
#define SERVER_HOST   "172.21.38.86"   // IP of the PC running backend/app.py
// =====================================================================

#define SERVER_PORT   5000
#define DEVICE_ID     "VAX_BOX_01"
#define DEVICE_KEY    "esp32-secret-token"           // must match backend/config.py DEVICE_KEYS

// Must match backend/config.py exactly. AES key must be exactly 16 characters.
#define AES_KEY_STR   "VaxShieldKey1234"
#define HMAC_KEY_STR  "VaxShieldHmacKey2026-change-me"

// ---------------- Pins (match your breadboard) ----------------
#define DHT_PIN     4     // DHT11 DATA
#define DHT_TYPE    DHT11
#define TRIG_PIN    18    // HC-SR04 Trig
#define ECHO_PIN    19    // HC-SR04 Echo (through 1k/2k voltage divider!)
#define BUZZER_PIN  25    // active buzzer +
#define LED_PIN     26    // LED anode (through 220 ohm)

// ---------------- Thresholds ----------------
#define TEMP_MIN_C        2.0f    // safe vaccine range
#define TEMP_MAX_C        8.0f
#define LID_OPEN_CM        7.0f    // closed ~5 cm, open ~9 cm
#define LID_HYSTERESIS_CM  1.0f    // OPEN above 8 cm, CLOSED below 6 cm
#define SEND_INTERVAL_MS  5000UL
