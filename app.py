
import os
import time
import sqlite3
import hashlib
import secrets
from datetime import datetime, timezone
from functools import wraps

from flask import (
    Flask, request, jsonify, g
)

app = Flask(__name__)

app.config["MAX_CONTENT_LENGTH"] = 100 * 1024 * 1024

DATABASE = os.getenv("DATABASE_PATH", "realstream.db")
SECRET_KEY = os.getenv("SECRET_KEY")

if not SECRET_KEY:
    raise RuntimeError("Set SECRET_KEY in your environment variables.")

UPLOAD_FOLDER = "uploads"
os.makedirs(UPLOAD_FOLDER, exist_ok=True)


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def initialize_database():
    db = sqlite3.connect(DATABASE)

    db.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            credits INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        )
    """)

    db.execute("""
        CREATE TABLE IF NOT EXISTS sessions (
            id TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            started_at REAL NOT NULL,
            last_billed_at REAL NOT NULL,
            active INTEGER NOT NULL DEFAULT 1,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    """)

    db.execute("""
        CREATE TABLE IF NOT EXISTS transactions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            credits INTEGER NOT NULL,
            description TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    """)

    db.commit()
    db.close()


def hash_password(password):
    salt = secrets.token_bytes(16)
    hashed = hashlib.scrypt(
        password.encode(),
        salt=salt,
        n=2**14,
        r=8,
        p=1
    )
    return salt.hex() + ":" + hashed.hex()


def verify_password(password, stored):
    try:
        salt_hex, hash_hex = stored.split(":")
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(hash_hex)

        actual = hashlib.scrypt(
            password.encode(),
            salt=salt,
            n=2**14,
            r=8,
            p=1
        )
        return secrets.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


def authenticate(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.headers.get("Authorization", "")

        if not token.startswith("Bearer "):
            return jsonify({"error": "Login required"}), 401

        token = token[7:]

        db = get_db()
        session = db.execute("""
            SELECT users.id, users.username, users.credits
            FROM users
            JOIN sessions ON sessions.user_id = users.id
            WHERE sessions.id = ? AND sessions.active = 1
        """, (token,)).fetchone()

        if not session:
            return jsonify({"error": "Invalid session"}), 401

        g.user = session
        return f(*args, **kwargs)

    return decorated


@app.route("/", methods=["GET"])
def home():
    return jsonify({
        "name": "RealStream",
        "status": "API online",
        "quality": "Ultra-realistic HD",
        "billing": "1 credit per 5 seconds"
    })


@app.route("/register", methods=["POST"])
def register():
    data = request.get_json(silent=True) or {}

    username = data.get("username", "").strip()
    password = data.get("password", "")

    if len(username) < 3 or len(username) > 40:
        return jsonify({"error": "Username must be 3-40 characters"}), 400

    if len(password) < 12:
        return jsonify({"error": "Password must be at least 12 characters"}), 400

    db = get_db()

    try:
        db.execute("""
            INSERT INTO users (username, password_hash, created_at)
            VALUES (?, ?, ?)
        """, (
            username,
            hash_password(password),
            datetime.now(timezone.utc).isoformat()
        ))
        db.commit()

        return jsonify({"message": "Account created successfully"}), 201

    except sqlite3.IntegrityError:
        return jsonify({"error": "Username already exists"}), 409


@app.route("/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}

    username = data.get("username", "").strip()
    password = data.get("password", "")

    db = get_db()

    user = db.execute("""
        SELECT * FROM users WHERE username = ?
    """, (username,)).fetchone()

    if not user or not verify_password(password, user["password_hash"]):
        return jsonify({"error": "Invalid login details"}), 401

    token = secrets.token_urlsafe(32)

    db.execute("""
        INSERT INTO sessions (id, user_id, started_at, last_billed_at)
        VALUES (?, ?, ?, ?)
    """, (token, user["id"], time.time(), time.time()))

    db.commit()

    return jsonify({
        "message": "Login successful",
        "token": token,
        "credits": user["credits"]
    })


@app.route("/credits", methods=["GET"])
@authenticate
def get_credits():
    return jsonify({
        "username": g.user["username"],
        "credits": g.user["credits"],
        "seconds_available": g.user["credits"] * 5
    })


@app.route("/admin/add-credits", methods=["POST"])
def add_credits():
    admin_key = os.getenv("ADMIN_KEY")

    if not admin_key or not secrets.compare_digest(
        request.headers.get("X-Admin-Key", ""),
        admin_key
    ):
        return jsonify({"error": "Unauthorized"}), 401

    data = request.get_json(silent=True) or {}
    username = data.get("username", "")
    credits = data.get("credits", 0)

    if type(credits) is not int or not 1 <= credits <= 100000:
        return jsonify({"error": "Invalid credit amount"}), 400

    db = get_db()
    user = db.execute(
        "SELECT id FROM users WHERE username = ?", (username,)
    ).fetchone()

    if not user:
        return jsonify({"error": "User not found"}), 404

    db.execute(
        "UPDATE users SET credits = credits + ? WHERE id = ?",
        (credits, user["id"])
    )

    db.execute("""
        INSERT INTO transactions
        (user_id, credits, description, created_at)
        VALUES (?, ?, ?, ?)
    """, (
        user["id"],
        credits,
        "Admin credit grant",
        datetime.now(timezone.utc).isoformat()
    ))

    db.commit()

    return jsonify({"message": "Credits added", "credits_added": credits})


@app.route("/stream/start", methods=["POST"])
@authenticate
def start_stream():
    db = get_db()

    user = db.execute(
        "SELECT credits FROM users WHERE id = ?",
        (g.user["id"],)
    ).fetchone()

    if user["credits"] < 1:
        return jsonify({"error": "Insufficient credits"}), 402

    session_id = secrets.token_urlsafe(24)
    now = time.time()

    db.execute("""
        INSERT INTO sessions
        (id, user_id, started_at, last_billed_at, active)
        VALUES (?, ?, ?, ?, 1)
    """, (session_id, g.user["id"], now, now))

    db.commit()

    return jsonify({
        "stream_session": session_id,
        "message": "Stream session created",
        "billing": "1 credit per 5 seconds"
    })


@app.route("/stream/stop", methods=["POST"])
@authenticate
def stop_stream():
    data = request.get_json(silent=True) or {}
    session_id = data.get("stream_session", "")

    db = get_db()

    session = db.execute("""
        SELECT * FROM sessions
        WHERE id = ? AND user_id = ? AND active = 1
    """, (session_id, g.user["id"])).fetchone()

    if not session:
        return jsonify({"error": "Active stream not found"}), 404

    db.execute("""
        UPDATE sessions SET active = 0
        WHERE id = ?
    """, (session_id,))

    db.commit()

    return jsonify({"message": "Stream stopped"})


initialize_database()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", 5000)))
