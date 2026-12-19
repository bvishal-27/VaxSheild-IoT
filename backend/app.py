import base64
import hashlib
import hmac
import json
import sqlite3
import time
from pathlib import Path

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from flask import Flask, jsonify, request, send_from_directory

import config


BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "vaxshield.db"

app = Flask(__name__, static_folder="static")


def db():
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def init_db():
    with db() as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS blocks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER NOT NULL,
                device TEXT NOT NULL,
                temp REAL NOT NULL,
                hum REAL NOT NULL,
                lid INTEGER NOT NULL,
                payload TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                hash TEXT NOT NULL,
                created_at INTEGER NOT NULL
            )
            """
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_blocks_device_ts ON blocks(device, ts)"
        )


def decrypt_packet(encoded, hmac_key):
    raw = base64.b64decode(encoded, validate=True)
    if len(raw) < 16 + 16 + 32:
        raise ValueError("packet too short")

    iv = raw[:16]
    ct = raw[16:-32]
    received_mac = raw[-32:]
    if len(ct) % 16 != 0:
        raise ValueError("invalid ciphertext length")

    expected_mac = hmac.new(hmac_key, iv + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(received_mac, expected_mac):
        raise ValueError("authentication failed")

    decryptor = Cipher(algorithms.AES(config.AES_KEY), modes.CBC(iv)).decryptor()
    padded_plain = decryptor.update(ct) + decryptor.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    return unpadder.update(padded_plain) + unpadder.finalize()


def compute_hash(payload, prev_hash):
    canonical = json.dumps(
        {"payload": payload, "prev_hash": prev_hash},
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    return hashlib.sha256(canonical).hexdigest()


def verify_block(block):
    errors = []
    try:
        plain = decrypt_packet(block["payload"], config.HMAC_KEY)
        packet = json.loads(plain)
    except (ValueError, TypeError, json.JSONDecodeError):
        packet = None
        errors.append("Tampered payload")

    expected_hash = compute_hash(block["payload"], block["prev_hash"])
    if block["hash"] != expected_hash:
        errors.append("Broken ledger chain")

    return packet, errors


@app.get("/api/config")
def api_config():
    return jsonify(
        temp_min=float(getattr(config, "TEMP_MIN", 30.0)),
        temp_max=float(getattr(config, "TEMP_MAX", 35.0)),
        hum_min=float(getattr(config, "HUM_MIN", 50.0)),
        hum_max=float(getattr(config, "HUM_MAX", 80.0)),
    )


@app.post("/api/ingest")
def ingest():
    device_key = request.headers.get("X-Device-Key", "")
    device = None
    for candidate, key in config.DEVICE_KEYS.items():
        if hmac.compare_digest(device_key, key):
            device = candidate
            break
    if device is None:
        return jsonify(ok=False, error="invalid device key"), 401

    try:
        plain = decrypt_packet(request.get_data(as_text=True), config.HMAC_KEY)
        packet = json.loads(plain)
    except (ValueError, TypeError, json.JSONDecodeError):
        return jsonify(ok=False, error="invalid or unauthenticated payload"), 400

    if packet.get("device") != device:
        return jsonify(ok=False, error="device mismatch"), 400

    required = {"ts", "temp", "hum", "lid"}
    if not required.issubset(packet):
        return jsonify(ok=False, error="missing fields"), 400

    try:
        ts = int(packet["ts"])
        temp = float(packet["temp"])
        hum = float(packet["hum"])
        lid = int(packet["lid"])
    except (ValueError, TypeError):
        return jsonify(ok=False, error="invalid field types"), 400

    now = int(time.time())
    if abs(now - ts) > config.MAX_CLOCK_SKEW_SECONDS:
        return jsonify(ok=False, error="timestamp outside allowed clock skew"), 400

    with db() as connection:
        previous = connection.execute(
            "SELECT ts FROM blocks WHERE device = ? ORDER BY id DESC LIMIT 1",
            (device,),
        ).fetchone()
        if previous and ts <= previous["ts"]:
            return jsonify(ok=False, error="replayed or stale packet"), 409

        last = connection.execute(
            "SELECT hash FROM blocks ORDER BY id DESC LIMIT 1"
        ).fetchone()
        prev_hash = last["hash"] if last else "0" * 64
        payload = request.get_data(as_text=True)
        block_hash = compute_hash(payload, prev_hash)
        cursor = connection.execute(
            """
            INSERT INTO blocks
                (ts, device, temp, hum, lid, payload, prev_hash, hash, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (ts, device, temp, hum, lid, payload, prev_hash, block_hash, now),
        )
        block = cursor.lastrowid

    hum_min = float(getattr(config, "HUM_MIN", 0.0))
    hum_max = float(getattr(config, "HUM_MAX", 100.0))
    alert = (
        temp < config.TEMP_MIN
        or temp > config.TEMP_MAX
        or hum < hum_min
        or hum > hum_max
        or lid == 1
    )
    return jsonify(ok=True, alert=alert, block=block)


@app.get("/api/status")
def status():
    with db() as connection:
        latest = connection.execute(
            "SELECT * FROM blocks ORDER BY id DESC LIMIT 1"
        ).fetchone()
        count = connection.execute("SELECT COUNT(*) AS count FROM blocks").fetchone()["count"]

    if latest is None:
        return jsonify(device_online=False, block_count=0, latest=None)

    packet, errors = verify_block(latest)
    latest_data = {
        "block": latest["id"],
        "ts": latest["ts"],
        "device": latest["device"],
        "temp": latest["temp"],
        "hum": latest["hum"],
        "lid": latest["lid"],
        "hash": latest["hash"],
        "prev_hash": latest["prev_hash"],
    }
    return jsonify(
        device_online=(int(time.time()) - latest["ts"] <= 30),
        block_count=count,
        latest=latest_data,
        tampered=len(errors) > 0,
        errors=errors,
    )


@app.get("/api/blocks")
def blocks():
    block_arg = request.args.get("block")
    if block_arg is not None:
        try:
            block_id = int(block_arg)
        except ValueError:
            return jsonify(error="block must be a positive integer"), 400
        if block_id < 1:
            return jsonify(error="block must be a positive integer"), 400
        query = "SELECT * FROM blocks WHERE id = ?"
        parameters = (block_id,)
    else:
        page_arg = request.args.get("page", "1")
        try:
            page = int(page_arg)
        except ValueError:
            return jsonify(error="page must be a positive integer"), 400
        if page < 1:
            return jsonify(error="page must be a positive integer"), 400
        query = "SELECT * FROM blocks ORDER BY id DESC LIMIT ? OFFSET ?"
        parameters = (50, (page - 1) * 50)

    with db() as connection:
        rows = connection.execute(query, parameters).fetchall()

    result = []
    tampered_at = None
    for row in rows:
        packet, errors = verify_block(row)
        item = {
            "block": row["id"],
            "ts": row["ts"],
            "device": row["device"],
            "temp": row["temp"],
            "hum": row["hum"],
            "lid": row["lid"],
            "hash": row["hash"],
            "prev_hash": row["prev_hash"],
            "tampered": bool(errors),
            "errors": errors,
        }
        result.append(item)
        if errors and tampered_at is None:
            tampered_at = row["id"]

    return jsonify(blocks=result, tampered_at=tampered_at)


@app.get("/")
def dashboard():
    return send_from_directory(app.static_folder, "dashboard.html")


init_db()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)