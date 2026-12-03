import os
import re
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from functools import wraps

from dotenv import load_dotenv
from flask import (
    Flask, abort, flash, redirect, render_template,
    request, session, url_for
)
from werkzeug.security import check_password_hash, generate_password_hash

load_dotenv()

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.permanent_session_lifetime = timedelta(minutes=20)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=False,  # Set to True when running behind HTTPS/TLS
)

DB_NAME = os.environ.get("DATABASE_NAME", "securefin.db")
AUDIT_LOG_FILE = os.environ.get("AUDIT_LOG_FILE", "audit.log")
VALID_ROLES = ("Customer", "Support_Staff", "System_Admin")
MAX_FAILED_ATTEMPTS = 5
LOCK_MINUTES = 10


def utc_now():
    return datetime.now(timezone.utc)


def write_audit_log(event_type, actor, details):
    """Append-only audit log for authentication and authorisation events."""
    line = f"{utc_now().isoformat()} | {event_type} | actor={actor} | {details}\n"
    with open(AUDIT_LOG_FILE, "a", encoding="utf-8") as log_file:
        log_file.write(line)


def get_db():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Create tables and seed sample users if the database is empty."""
    with get_db() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'Customer',
                sample_balance TEXT NOT NULL DEFAULT 'MYR 1,250.00',
                failed_attempts INTEGER NOT NULL DEFAULT 0,
                locked_until TEXT
            )
            """
        )

        seed_users = [
            ("admin_demo", "admin@securefin.local", "AdminPass!234", "System_Admin", "MYR 0.00"),
            ("support_demo", "support@securefin.local", "SupportPass!234", "Support_Staff", "MYR 0.00"),
            ("cust_demo", "customer@securefin.local", "CustomerPass!234", "Customer", "MYR 4,820.50"),
        ]
        for username, email, raw_pw, role, balance in seed_users:
            existing = conn.execute(
                "SELECT id FROM users WHERE username = ?", (username,)
            ).fetchone()
            if not existing:
                conn.execute(
                    """
                    INSERT INTO users (username, email, password_hash, role, sample_balance)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (username, email, generate_password_hash(raw_pw), role, balance),
                )
        conn.commit()


def current_db_user():
    """Re-read the user from the database on every request so role/lock changes apply immediately."""
    user_id = session.get("user_id")
    if not user_id:
        return None
    with get_db() as conn:
        return conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()


def validate_password(password):
    if len(password) < 10:
        return "Password must be at least 10 characters long."
    if not re.search(r"[A-Z]", password) or not re.search(r"[a-z]", password):
        return "Password must include both uppercase and lowercase letters."
    if not re.search(r"\d", password) or not re.search(r"[^A-Za-z0-9]", password):
        return "Password must include at least one number and one symbol."
    return None


@app.route("/")
def index():
    return redirect(url_for("register"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not re.match(r"^[a-zA-Z0-9_]{3,20}$", username):
            flash("Username must be 3-20 letters, numbers, or underscores.", "danger")
            return render_template("register.html")

        if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
            flash("Please enter a valid email address.", "danger")
            return render_template("register.html")

        pw_error = validate_password(password)
        if pw_error:
            flash(pw_error, "danger")
            return render_template("register.html")

        try:
            with get_db() as conn:
                conn.execute(
                    """
                    INSERT INTO users (username, email, password_hash, role, sample_balance)
                    VALUES (?, ?, ?, 'Customer', 'MYR 1,500.00')
                    """,
                    (username, email, generate_password_hash(password)),
                )
                conn.commit()
            write_audit_log("USER_REGISTERED", username, f"email={email} role=Customer")
            flash("Account created as Customer. You can sign in now.", "success")
            return redirect(url_for("register"))
        except sqlite3.IntegrityError:
            write_audit_log("REGISTER_CONFLICT", username or "unknown", "duplicate username/email")
            flash("Unable to register with those details.", "danger")

    return render_template("register.html")


init_db()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001, debug=False)
