"""Pretend to be the ESP32. Use it to test the backend + dashboard without hardware.

  python tools/simulate.py                       # 20 readings, 1 s apart
  python tools/simulate.py --count 100 --interval 2
"""
import argparse, base64, hashlib, hmac, json, os, random, sys, time, urllib.request, urllib.error
from urllib.parse import urlsplit, urlunsplit
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "backend"))
import config
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding


def make_packet(obj):
    plain = json.dumps(obj, separators=(",", ":")).encode()
    p = padding.PKCS7(128).padder()
    padded = p.update(plain) + p.finalize()
    iv = os.urandom(16)
    enc = Cipher(algorithms.AES(config.AES_KEY), modes.CBC(iv)).encryptor()
    ct = enc.update(padded) + enc.finalize()
    mac = hmac.new(config.HMAC_KEY, iv + ct, hashlib.sha256).digest()
    return base64.b64encode(iv + ct + mac).decode()


def post(url, body, key):
    req = urllib.request.Request(url, data=body.encode(), method="POST",
                                 headers={"Content-Type": "text/plain", "X-Device-Key": key})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def ingest_url(url):
    parts = urlsplit(url)
    path = parts.path.rstrip("/")
    if not path.endswith("/api/ingest"):
        path += "/api/ingest"
    return urlunsplit(parts._replace(path=path))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://127.0.0.1:5000",
                    help="Backend base URL or full /api/ingest URL")
    ap.add_argument("--count", type=int, default=20)
    ap.add_argument("--interval", type=float, default=1.0)
    a = ap.parse_args()
    url = ingest_url(a.url)
    key = config.DEVICE_KEYS["VAX_BOX_01"]
    last_ts = 0
    for i in range(a.count):
        temp = round(random.uniform(4.0, 6.0), 1)
        lid = 0
        if i == 12: temp = 9.4          # temperature breach
        if i == 15: lid = 1             # lid opened
        last_ts = max(last_ts + 1, int(time.time()))   # unique timestamp per reading
        obj = {"device": "VAX_BOX_01", "ts": last_ts, "temp": temp,
               "hum": round(random.uniform(40, 60), 1), "lid": lid}
        print(i + 1, post(url, make_packet(obj), key))
        time.sleep(a.interval)
