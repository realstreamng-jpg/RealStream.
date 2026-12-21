
import os
import time
import sqlite3
import hashlib
import secrets
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path

# Temporary writable storage for Vercel testing.
os.environ.setdefault("UPLOAD_FOLDER", "/tmp/realstream-uploads")

from flask import Flask, request, jsonify, g, render_template
from uploads import save_upload
from ai_engine import create_job, get_job


app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 105 * 1024 * 1024

# Temporary fallback for initial testing.
# Set a strong SECRET_KEY environment variable before production.
SECRET_KEY = os.getenv("SECRET_KEY") or "realstream-development-only"
app.config["SECRET_KEY"] = SECRET_KEY

DATABASE = os.getenv("DATABASE_PATH", "/tmp/realstream.db")

UPLOAD_FOLDER = os.path.realpath(
    os.getenv("UPLOAD_FOLDER", "/tmp/realstream-uploads")
)


def initialize_database(db):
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


def get_db():
    if "db" not in g:
        database_path = Path(DATABASE)
        database_path.parent.mkdir(parents=True, exist_ok=True)

        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")

        initialize_database(g.db)

    return g.db


@app.teardown_appcontext
def close_db(error=None):
    db = g.pop("db", None)
    if db is not None:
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

        if not token.startswith("auth_"):
            return jsonify({"error": "Invalid login session"}), 401

        session = get_db().execute("""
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


@app.errorhandler(413)
def file_too_large(error):
    return jsonify({"error": "Upload exceeds 105 MB"}), 413


# HOMEPAGE
@app.route("/", methods=["GET"])
def home():
    return render_template("index.html")


@app.route("/register", methods=["POST"])
def register():
    data = request.get_json(silent=True) or {}

    username = data.get("username", "")
    password = data.get("password", "")

    if not isinstance(username, str) or not 3 <= len(username) <= 40:
        return jsonify({
            "error": "Username must be 3-40 characters"
        }), 400

    if not isinstance(password, str) or len(password) < 12:
        return jsonify({
            "error": "Password must be at least 12 characters"
        }), 400

    try:
        db = get_db()

        db.execute("""
            INSERT INTO users (username, password_hash, created_at)
            VALUES (?, ?, ?)
        """, (
            username,
            hash_password(password),
            datetime.now(timezone.utc).isoformat()
        ))

        db.commit()

        return jsonify({"message": "Account created"}), 201

    except sqlite3.IntegrityError:
        return jsonify({
            "error": "Username already exists"
        }), 409


@app.route("/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}

    username = data.get("username", "")
    password = data.get("password", "")

    if not isinstance(username, str) or not isinstance(password, str):
        return jsonify({"error": "Invalid login details"}), 400

    user = get_db().execute(
        "SELECT * FROM users WHERE username = ?",
        (username,)
    ).fetchone()

    if not user or not verify_password(
        password,
        user["password_hash"]
    ):
        return jsonify({"error": "Invalid login details"}), 401

    token = "auth_" + secrets.token_urlsafe(32)
    now = time.time()

    db = get_db()

    db.execute("""
        INSERT INTO sessions (id, user_id, started_at, last_billed_at)
        VALUES (?, ?, ?, ?)
    """, (token, user["id"], now, now))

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

    if not isinstance(username, str):
        return jsonify({"error": "Invalid username"}), 400

    if type(credits) is not int or not 1 <= credits <= 100000:
        return jsonify({"error": "Invalid credit amount"}), 400

    db = get_db()

    user = db.execute(
        "SELECT id FROM users WHERE username = ?",
        (username,)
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

    return jsonify({
        "message": "Credits added",
        "credits_added": credits
    })


@app.route("/upload/reference-image", methods=["POST"])
@authenticate
def upload_reference_image():
    try:
        saved_file = save_upload(
            request.files.get("file"),
            "image",
            g.user["id"]
        )

        return jsonify({
            "message": "Reference image uploaded",
            "file": saved_file
        }), 201

    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@app.route("/upload/driving-video", methods=["POST"])
@authenticate
def upload_driving_video():
    try:
        saved_file = save_upload(
            request.files.get("file"),
            "video",
            g.user["id"]
        )

        return jsonify({
            "message": "Video uploaded",
            "file": saved_file
        }), 201

    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@app.route("/transform/create", methods=["POST"])
@authenticate
def create_transformation():
    data = request.get_json(silent=True) or {}

    image_file = data.get("image_file", "")
    video_file = data.get("video_file", "")
    quality = data.get("quality", "HD")

    if not isinstance(image_file, str) or not isinstance(video_file, str):
        return jsonify({"error": "Invalid file references"}), 400

    user_prefix = str(g.user["id"]) + "/"

    if not image_file.startswith(user_prefix):
        return jsonify({"error": "Invalid image file"}), 400

    if not video_file.startswith(user_prefix):
        return jsonify({"error": "Invalid video file"}), 400

    image_path = os.path.realpath(
        os.path.join(UPLOAD_FOLDER, image_file)
    )

    video_path = os.path.realpath(
        os.path.join(UPLOAD_FOLDER, video_file)
    )

    if not image_path.startswith(UPLOAD_FOLDER + os.sep):
        return jsonify({"error": "Invalid image path"}), 400

    if not video_path.startswith(UPLOAD_FOLDER + os.sep):
        return jsonify({"error": "Invalid video path"}), 400

    if not os.path.isfile(image_path) or not os.path.isfile(video_path):
        return jsonify({"error": "Uploaded files not found"}), 404

    try:
        job_id = create_job(
            g.user["id"],
            image_path,
            video_path,
            quality
        )

        return jsonify({
            "message": "Transformation job created",
            "job_id": job_id,
            "status": "queued"
        }), 201

    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@app.route("/transform/status/<job_id>", methods=["GET"])
@authenticate
def transformation_status(job_id):
    job = get_job(job_id, g.user["id"])

    if not job:
        return jsonify({"error": "Job not found"}), 404

    return jsonify({
        "job_id": job["job_id"],
        "status": job["status"],
        "quality": job["quality"],
        "result": job["result"],
        "error": job["error"]
    })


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

    session_id = "stream_" + secrets.token_urlsafe(24)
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

    db.execute(
        "UPDATE sessions SET active = 0 WHERE id = ?",
        (session_id,)
    )

    db.commit()

    return jsonify({"message": "Stream stopped"})


if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.getenv("PORT", 5000))
    )
