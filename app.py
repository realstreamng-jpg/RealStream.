
import os
import time
import sqlite3
import hashlib
import secrets
import uuid
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path

from werkzeug.utils import secure_filename
from flask import (
    Flask, request, jsonify, g, render_template, send_file
)

from uploads import save_upload
from ai_engine import create_job, get_job


app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 105 * 1024 * 1024

SECRET_KEY = os.getenv("SECRET_KEY") or "realstream-development-only"
app.config["SECRET_KEY"] = SECRET_KEY

DATABASE = os.getenv("DATABASE_PATH", "/tmp/realstream.db")
UPLOAD_FOLDER = os.path.realpath(
    os.getenv("UPLOAD_FOLDER", "/tmp/realstream-uploads")
)

RECEIPT_FOLDER = Path(UPLOAD_FOLDER) / "payment-receipts"
ALLOWED_RECEIPTS = {".jpg", ".jpeg", ".png", ".webp"}
MAX_RECEIPT_SIZE = 8 * 1024 * 1024

OWNER_EMAIL = "realstream.ng@gmail.com"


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

    db.execute("""
        CREATE TABLE IF NOT EXISTS payment_requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            package_name TEXT NOT NULL,
            amount INTEGER NOT NULL,
            receipt_file TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            credits_granted INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            reviewed_at TEXT,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    """)

    db.commit()


def get_db():
    if "db" not in g:
        Path(DATABASE).parent.mkdir(parents=True, exist_ok=True)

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

        if not token.startswith("Bearer auth_"):
            return jsonify({"error": "Login required"}), 401

        session = get_db().execute("""
            SELECT users.id, users.username, users.credits
            FROM users
            JOIN sessions ON sessions.user_id = users.id
            WHERE sessions.id = ? AND sessions.active = 1
        """, (token[7:],)).fetchone()

        if not session:
            return jsonify({"error": "Invalid session"}), 401

        g.user = session
        return f(*args, **kwargs)

    return decorated


def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        admin_key = os.getenv("ADMIN_KEY")

        supplied_key = request.headers.get("X-Admin-Key", "")

        if not admin_key or not secrets.compare_digest(
            supplied_key, admin_key
        ):
            return jsonify({"error": "Admin access denied"}), 401

        return f(*args, **kwargs)

    return decorated


def save_receipt(upload):
    if not upload or not upload.filename:
        raise ValueError("Please upload your payment receipt")

    filename = secure_filename(upload.filename)
    extension = Path(filename).suffix.lower()

    if extension not in ALLOWED_RECEIPTS:
        raise ValueError("Receipt must be JPG, PNG or WEBP")

    data = upload.stream.read(MAX_RECEIPT_SIZE + 1)

    if not data:
        raise ValueError("Receipt file is empty")

    if len(data) > MAX_RECEIPT_SIZE:
        raise ValueError("Receipt must not exceed 8 MB")

    RECEIPT_FOLDER.mkdir(parents=True, exist_ok=True)

    new_name = uuid.uuid4().hex + extension
    destination = RECEIPT_FOLDER / new_name

    with destination.open("xb") as file:
        file.write(data)

    return new_name


@app.errorhandler(413)
def file_too_large(error):
    return jsonify({"error": "Upload exceeds the allowed size"}), 413


@app.route("/", methods=["GET"])
def home():
    return render_template("index.html")


# PUBLIC REGISTERED USER COUNT
@app.route("/stats", methods=["GET"])
def stats():
    count = get_db().execute(
        "SELECT COUNT(*) AS total FROM users"
    ).fetchone()["total"]

    return jsonify({"registered_users": count})


# ACCOUNT REGISTRATION
@app.route("/register", methods=["POST"])
def register():
    data = request.get_json(silent=True) or {}

    username = data.get("username", "")
    password = data.get("password", "")

    if not isinstance(username, str) or not 3 <= len(username) <= 40:
        return jsonify({
            "error": "Username must be 3-40 characters"
        }), 400

    if not isinstance(password, str) or len(password) < 5:
        return jsonify({
            "error": "Password must be at least 5 characters"
        }), 400

    try:
        db = get_db()

        db.execute("""
            INSERT INTO users (username, password_hash, created_at)
            VALUES (?, ?, ?)
        """, (
            username.strip(),
            hash_password(password),
            datetime.now(timezone.utc).isoformat()
        ))

        db.commit()

        return jsonify({"message": "Account created"}), 201

    except sqlite3.IntegrityError:
        return jsonify({"error": "Username already exists"}), 409


# LOGIN
@app.route("/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}

    username = data.get("username", "")
    password = data.get("password", "")

    if not isinstance(username, str) or not isinstance(password, str):
        return jsonify({"error": "Invalid login details"}), 400

    user = get_db().execute(
        "SELECT * FROM users WHERE username = ?",
        (username.strip(),)
    ).fetchone()

    if not user or not verify_password(password, user["password_hash"]):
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
        "username": user["username"],
        "credits": user["credits"]
    })


# CUSTOMER DASHBOARD DETAILS
@app.route("/me", methods=["GET"])
@authenticate
def my_account():
    return jsonify({
        "username": g.user["username"],
        "credits": g.user["credits"]
    })


@app.route("/credits", methods=["GET"])
@authenticate
def get_credits():
    return jsonify({
        "username": g.user["username"],
        "credits": g.user["credits"],
        "seconds_available": g.user["credits"] * 5
    })


@app.route("/logout", methods=["POST"])
@authenticate
def logout():
    token = request.headers.get("Authorization", "")[7:]

    db = get_db()
    db.execute(
        "UPDATE sessions SET active = 0 WHERE id = ?",
        (token,)
    )
    db.commit()

    return jsonify({"message": "Logged out"})


# CUSTOMER PAYMENT REQUEST WITH RECEIPT
@app.route("/payments/request", methods=["POST"])
@authenticate
def payment_request():
    package_name = request.form.get("package_name", "").strip()
    amount = request.form.get("amount", "")

    if package_name not in [
        "Starter", "Basic", "Standard", "Professional", "Premium"
    ]:
        return jsonify({"error": "Invalid package"}), 400

    try:
        amount = int(amount)
    except (ValueError, TypeError):
        return jsonify({"error": "Invalid payment amount"}), 400

    if not 1 <= amount <= 100000000:
        return jsonify({"error": "Invalid payment amount"}), 400

    try:
        receipt_name = save_receipt(request.files.get("receipt"))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400

    db = get_db()
    cursor = db.execute("""
        INSERT INTO payment_requests
        (user_id, package_name, amount, receipt_file, created_at)
        VALUES (?, ?, ?, ?, ?)
    """, (
        g.user["id"],
        package_name,
        amount,
        receipt_name,
        datetime.now(timezone.utc).isoformat()
    ))

    db.commit()

    return jsonify({
        "message": "Payment request submitted for review",
        "payment_request_id": cursor.lastrowid,
        "status": "pending"
    }), 201


# ADMIN: VIEW PAYMENT REQUESTS
@app.route("/admin/payments", methods=["GET"])
@admin_required
def admin_payments():
    rows = get_db().execute("""
        SELECT
            payment_requests.id,
            users.username,
            payment_requests.package_name,
            payment_requests.amount,
            payment_requests.status,
            payment_requests.credits_granted,
            payment_requests.created_at
        FROM payment_requests
        JOIN users ON users.id = payment_requests.user_id
        ORDER BY payment_requests.id DESC
    """).fetchall()

    return jsonify({"payments": [dict(row) for row in rows]})


# ADMIN: VIEW PAYMENT RECEIPT
@app.route("/admin/payments/<int:payment_id>/receipt", methods=["GET"])
@admin_required
def admin_payment_receipt(payment_id):
    payment = get_db().execute("""
        SELECT receipt_file FROM payment_requests WHERE id = ?
    """, (payment_id,)).fetchone()

    if not payment:
        return jsonify({"error": "Payment request not found"}), 404

    receipt_path = RECEIPT_FOLDER / payment["receipt_file"]

    if not receipt_path.is_file():
        return jsonify({"error": "Receipt file not found"}), 404

    return send_file(receipt_path)


# ADMIN: APPROVE OR REJECT PAYMENT
@app.route("/admin/payments/<int:payment_id>/review", methods=["POST"])
@admin_required
def review_payment(payment_id):
    data = request.get_json(silent=True) or {}

    decision = data.get("decision")
    credits = data.get("credits", 0)

    if decision not in ["approve", "reject"]:
        return jsonify({"error": "Choose approve or reject"}), 400

    if decision == "approve":
        if type(credits) is not int or not 1 <= credits <= 100000:
            return jsonify({"error": "Enter valid credits"}), 400
    else:
        credits = 0

    db = get_db()

    payment = db.execute("""
        SELECT * FROM payment_requests
        WHERE id = ?
    """, (payment_id,)).fetchone()

    if not payment:
        return jsonify({"error": "Payment request not found"}), 404

    if payment["status"] != "pending":
        return jsonify({"error": "This request has already been reviewed"}), 409

    now = datetime.now(timezone.utc).isoformat()

    if decision == "approve":
        db.execute("""
            UPDATE users
            SET credits = credits + ?
            WHERE id = ?
        """, (credits, payment["user_id"]))

        db.execute("""
            INSERT INTO transactions
            (user_id, credits, description, created_at)
            VALUES (?, ?, ?, ?)
        """, (
            payment["user_id"],
            credits,
            "Approved package payment: " + payment["package_name"],
            now
        ))

        status = "approved"
    else:
        status = "rejected"

    db.execute("""
        UPDATE payment_requests
        SET status = ?, credits_granted = ?, reviewed_at = ?
        WHERE id = ?
    """, (status, credits, now, payment_id))

    db.commit()

    return jsonify({
        "message": "Payment " + status,
        "credits_granted": credits
    })


# ADMIN: MANUALLY ADD CREDITS
@app.route("/admin/add-credits", methods=["POST"])
@admin_required
def add_credits():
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

    now = datetime.now(timezone.utc).isoformat()

    db.execute(
        "UPDATE users SET credits = credits + ? WHERE id = ?",
        (credits, user["id"])
    )

    db.execute("""
        INSERT INTO transactions
        (user_id, credits, description, created_at)
        VALUES (?, ?, ?, ?)
    """, (user["id"], credits, "Admin credit grant", now))

    db.commit()

    return jsonify({
        "message": "Credits added",
        "credits_added": credits
    })


# ADMIN: VIEW REGISTERED USERS
@app.route("/admin/users", methods=["GET"])
@admin_required
def admin_users():
    rows = get_db().execute("""
        SELECT id, username, credits, created_at
        FROM users
        ORDER BY id DESC
    """).fetchall()

    return jsonify({"users": [dict(row) for row in rows]})


# UPLOAD REFERENCE IMAGE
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


# UPLOAD VIDEO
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


# CREATE TRANSFORMATION JOB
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

    image_path = os.path.realpath(os.path.join(UPLOAD_FOLDER, image_file))
    video_path = os.path.realpath(os.path.join(UPLOAD_FOLDER, video_file))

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


# STREAM SESSION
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
