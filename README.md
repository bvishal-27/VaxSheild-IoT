# VaxShield: vaccine box monitor

ESP32 + DHT11 + HC-SR04 + buzzer + LED -> encrypted Wi-Fi -> Flask backend -> blockchain-style ledger -> live dashboard.

```
VaxShield/
  platformio.ini        PlatformIO project (ESP32)
  config.h              EDIT: Wi-Fi, server IP, keys, pins
  main.cpp              ESP32 firmware
  backend/app.py        Flask server (decrypt, verify, ledger, API)
  backend/config.py     Keys (must match config.h)
  backend/static/dashboard.html
  tools/simulate.py     Fake ESP32 for testing without hardware
```

## 1. Wiring

| Part | Part pin | ESP32 pin |
|---|---|---|
| DHT11 module | VCC (+) | 3V3 |
| | DATA (S/OUT) | D4 (GPIO4) |
| | GND (-) | GND |
| HC-SR04 | VCC | VIN (5 V) |
| | Trig | D18 |
| | Echo | **D19 through a voltage divider** (below) |
| | GND | GND |
| Buzzer (active) | + | D25 |
| | - | GND |
| LED | anode (long leg) | D26 through a 220 ohm resistor |
| | cathode (short leg) | GND |

**Echo voltage divider (required):** the HC-SR04 Echo pin outputs 5 V, and the ESP32 pins tolerate only 3.3 V.
`Echo -> 1 kohm -> D19 -> 2 kohm -> GND` (D19 connects at the point between the two resistors).
All GND pins must be connected together.

## 2. Start the backend (PC)

```
cd backend
pip install -r requirements.txt
python app.py
```
Open http://localhost:5000. Keep this window open.

Find your PC's IP: Windows `ipconfig` (IPv4 Address), Mac/Linux `ifconfig` or `ip a`.
Windows: when asked, click "Allow access" for Python on **Private networks**, otherwise the ESP32 cannot connect.

## 3. Flash the ESP32 (VS Code)

1. Install the **PlatformIO IDE** extension, then File > Open Folder > `VaxShield`.
2. Edit `config.h`: set `WIFI_SSID`, `WIFI_PASS`, `SERVER_HOST` (your PC IP).
3. Plug in the ESP32 and click the PlatformIO **Upload** arrow, then **Serial Monitor** (plug icon).
4. The PC and the ESP32 must be on the **same 2.4 GHz Wi-Fi** network.

Expected serial output every 5 seconds:
```
Temp: 27.0 C | Hum: 55.0 % | Dist: 6.2 cm | Lid: CLOSED | Alert: YES
Server HTTP 200: {"alert":true,"block":5,"ok":true,...}
```
Room temperature is above 8 C, so Alert: YES is correct until the box is actually cold.

## 4. Test without hardware

With the backend running: `python tools/simulate.py` and watch the dashboard update. `--url` accepts either the backend base URL or the full `/api/ingest` URL.

## Tamper test (demo)

Open `backend/vaxshield.db` in a SQLite viewer, change any `payload`, refresh the dashboard: the badge shows "Tampered at block N".

## Troubleshooting

| Symptom | Fix |
|---|---|
| `DHT11 read failed` | DATA wire on D4, VCC on 3V3, GND connected. Some modules need a 10 kohm pull-up from DATA to 3V3 (bare 4-pin sensors). |
| Distance always 999 or lid always OPEN | Echo divider wrong, Trig/Echo swapped, or sensor VCC not on VIN/5 V. |
| `HTTP POST failed: connection refused` | `app.py` not running, wrong `SERVER_HOST`, or the firewall is blocking port 5000. |
| Server HTTP 401 | `DEVICE_KEY` differs from `backend/config.py`. |
| Server HTTP 400 | `AES_KEY_STR` or `HMAC_KEY_STR` differs from `backend/config.py`. |
| Upload fails ("Connecting......") | Hold the BOOT button while it connects, or set `upload_speed = 115200`. |
| Dashboard says "Device offline" | No reading in 30 seconds: check power, Wi-Fi and the serial monitor. |

## Security notes
- Payloads are AES-128-CBC encrypted and authenticated with HMAC-SHA256; replayed and stale packets are rejected.
- Change all keys in `config.h` and `backend/config.py` before real use. They are demo values.
- Traffic is plain HTTP on your LAN. For production, put the backend behind HTTPS.
- The DHT11 is only accurate to about +/-2 C. Use a DS18B20 for a real vaccine box.


# VaxShield: vaccine box monitor

ESP32 + DHT11 + HC-SR04 + buzzer + LED -> encrypted Wi-Fi -> Flask backend -> blockchain-style ledger -> live dashboard.

```
VaxShield/
  platformio.ini        PlatformIO project (ESP32)
  include/config.h      EDIT: Wi-Fi, server IP, keys, pins
  src/main.cpp          ESP32 firmware
  backend/app.py        Flask server (decrypt, verify, ledger, API)
  backend/config.py     Keys (must match config.h)
  backend/static/dashboard.html
  tools/simulate.py     Fake ESP32 for testing without hardware
```

## 1. Wiring

| Part | Part pin | ESP32 pin |
|---|---|---|
| DHT11 module | VCC (+) | 3V3 |
| | DATA (S/OUT) | D4 (GPIO4) |
| | GND (-) | GND |
| HC-SR04 | VCC | VIN (5 V) |
| | Trig | D18 |
| | Echo | **D19 through a voltage divider** (below) |
| | GND | GND |
| Buzzer (active) | + | D25 |
| | - | GND |
| LED | anode (long leg) | D26 through a 220 ohm resistor |
| | cathode (short leg) | GND |

**Echo voltage divider (required):** the HC-SR04 Echo pin outputs 5 V, and the ESP32 pins tolerate only 3.3 V.
`Echo -> 1 kohm -> D19 -> 2 kohm -> GND` (D19 connects at the point between the two resistors).
All GND pins must be connected together.

## 2. Start the backend (PC)

```
cd backend
pip install -r requirements.txt
python app.py
```
Open http://localhost:5000. Keep this window open.

Find your PC's IP: Windows `ipconfig` (IPv4 Address), Mac/Linux `ifconfig` or `ip a`.
Windows: when asked, click "Allow access" for Python on **Private networks**, otherwise the ESP32 cannot connect.

## 3. Flash the ESP32 (VS Code)

1. Install the **PlatformIO IDE** extension, then File > Open Folder > `VaxShield`.
2. Edit `include/config.h`: set `WIFI_SSID`, `WIFI_PASS`, `SERVER_HOST` (your PC IP).
3. Plug in the ESP32 and click the PlatformIO **Upload** arrow, then **Serial Monitor** (plug icon).
4. The PC and the ESP32 must be on the **same 2.4 GHz Wi-Fi** network.

Expected serial output every 5 seconds:
```
Temp: 27.0 C | Hum: 55.0 % | Dist: 6.2 cm | Lid: CLOSED | Alert: YES
Server HTTP 200: {"alert":true,"block":5,"ok":true,...}
```
Room temperature is above 8 C, so Alert: YES is correct until the box is actually cold.

## 4. Test without hardware

With the backend running: `python tools/simulate.py` and watch the dashboard update.

## Tamper test (demo)

Open `backend/vaxshield.db` in a SQLite viewer, change any `payload`, refresh the dashboard: the badge shows "Tampered at block N".

## Troubleshooting

| Symptom | Fix |
|---|---|
| `DHT11 read failed` | DATA wire on D4, VCC on 3V3, GND connected. Some modules need a 10 kohm pull-up from DATA to 3V3 (bare 4-pin sensors). |
| Distance always 999 or lid always OPEN | Echo divider wrong, Trig/Echo swapped, or sensor VCC not on VIN/5 V. |
| `HTTP POST failed: connection refused` | `app.py` not running, wrong `SERVER_HOST`, or the firewall is blocking port 5000. |
| Server HTTP 401 | `DEVICE_KEY` differs from `backend/config.py`. |
| Server HTTP 400 | `AES_KEY_STR` or `HMAC_KEY_STR` differs from `backend/config.py`. |
| Upload fails ("Connecting......") | Hold the BOOT button while it connects, or set `upload_speed = 115200`. |
| Dashboard says "Device offline" | No reading in 30 seconds: check power, Wi-Fi and the serial monitor. |

## Security notes
- Payloads are AES-128-CBC encrypted and authenticated with HMAC-SHA256; replayed and stale packets are rejected.
- Change all keys in `config.h` and `backend/config.py` before real use. They are demo values.
- Traffic is plain HTTP on your LAN. For production, put the backend behind HTTPS.
- The DHT11 is only accurate to about +/-2 C. Use a DS18B20 for a real vaccine box.# VaxSheild-Working
