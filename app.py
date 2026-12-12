import os
import json
import sqlite3
import hashlib
from datetime import datetime, timezone
from flask import Flask, request, jsonify, send_from_directory
import requests

BASE = os.path.dirname(os.path.abspath(__file__))
PAGE = os.path.join(BASE, "page")
HITS = os.path.join(BASE, "hits")
os.makedirs(HITS, exist_ok=True)
DB = os.path.join(HITS, "_index.sqlite3")

# Хэш пароля "Мишель" (SHA-256)
ADMIN_PASSWORD_HASH = "a8822e5b7f1b6142f6b606d20d5b38f3b5e5bb71ec6e48e0fb7597c7b29551a5"

app = Flask(__name__, static_folder=PAGE, static_url_path="")

def _db():
    con = sqlite3.connect(DB)
    con.execute("""
        CREATE TABLE IF NOT EXISTS hits (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device TEXT, ts TEXT, ip TEXT, lat REAL, lon REAL,
            accuracy REAL, source TEXT, ua TEXT
        )
    """)
    con.commit()
    con.close()

_db()

def _ip(req):
    xff = req.headers.get("X-Forwarded-For")
    return xff.split(",")[0].strip() if xff else req.remote_addr

def _detect_source(ua):
    ua = (ua or "").lower()
    if "telegram" in ua: return "Telegram"
    if "discord" in ua: return "Discord"
    if "whatsapp" in ua: return "WhatsApp"
    if "viber" in ua: return "Viber"
    if "instagram" in ua: return "Instagram"
    if "fbav" in ua or "fb_iab" in ua: return "Facebook"
    if "max" in ua or "oneme" in ua: return "MAX"
    if "iphone" in ua or "ipad" in ua: return "Safari (iOS)"
    if "android" in ua: return "Chrome (Android)"
    return "Браузер"

@app.route("/")
def index():
    return send_from_directory(PAGE, "index.html")

@app.route("/dashboard")
def dashboard():
    return send_from_directory(PAGE, "dashboard.html")

@app.route("/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    password = data.get("password", "")
    
    # Шифруем введенный пароль и сравниваем с хэшем
    input_hash = hashlib.sha256(password.encode()).hexdigest()
    if input_hash == ADMIN_PASSWORD_HASH:
        return jsonify({"ok": True})
    return jsonify({"ok": False, "error": "Неверный пароль"}), 401

@app.route("/collect", methods=["POST"])
def collect():
    data = request.get_json(silent=True) or {}
    ip = _ip(request)
    ua = request.headers.get("User-Agent", "")
    lat, lon, acc = data.get("lat"), data.get("lon"), data.get("accuracy")
    device = data.get("device", "unknown")

    ts = datetime.now(timezone.utc).isoformat()
    src = _detect_source(ua)

    con = sqlite3.connect(DB)
    row = con.execute("SELECT id FROM hits WHERE device=?", (device,)).fetchone()
    if row:
        con.execute("UPDATE hits SET ts=?, ip=?, lat=?, lon=?, accuracy=?, source=?, ua=? WHERE id=?",
                    (ts, ip, 
                     float(lat) if lat is not None else None, 
                     float(lon) if lon is not None else None, 
                     float(acc) if acc is not None else None, 
                     src, ua, row[0]))
    else:
        con.execute("INSERT INTO hits (device, ts, ip, lat, lon, accuracy, source, ua) VALUES (?,?,?,?,?,?,?,?)",
                    (device, ts, ip, 
                     float(lat) if lat is not None else None, 
                     float(lon) if lon is not None else None, 
                     float(acc) if acc is not None else None, 
                     src, ua))
    con.commit()
    con.close()
    return jsonify({"ok": True})

@app.route("/hits")
def hits():
    con = sqlite3.connect(DB)
    rows = con.execute("SELECT device, ts, ip, lat, lon, accuracy, source, ua FROM hits ORDER BY id DESC").fetchall()
    con.close()
    keys = ("device", "ts", "ip", "lat", "lon", "accuracy", "source", "ua")
    return jsonify([dict(zip(keys, r)) for r in rows])

@app.route("/clear", methods=["POST"])
def clear():
    import shutil
    shutil.rmtree(HITS, ignore_errors=True)
    os.makedirs(HITS, exist_ok=True)
    _db()
    return jsonify({"ok": True, "msg": "История очищена"})

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=False)
