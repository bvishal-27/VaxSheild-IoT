# Keys must match include/config.h in the firmware.
AES_KEY = b"VaxShieldKey1234"                      # exactly 16 bytes
HMAC_KEY = b"VaxShieldHmacKey2026-change-me"
DEVICE_KEYS = {"VAX_BOX_01": "esp32-secret-token"}  # device id -> X-Device-Key

TEMP_MIN, TEMP_MAX = 2.0, 8.0
MAX_CLOCK_SKEW_SECONDS = 600     # reject readings whose device timestamp is older/newer than this
ALLOW_PLAIN_JSON = False         # keep False: only encrypted + authenticated payloads are accepted
