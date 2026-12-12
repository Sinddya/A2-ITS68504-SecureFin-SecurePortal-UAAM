import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import smtplib
import ssl
import time
from contextlib import closing
from email.message import EmailMessage

import click
from datetime import datetime, timedelta, timezone
from functools import wraps

from dotenv import load_dotenv
from flask import (
    Flask, abort, flash, redirect, render_template,
    request, session, url_for
)
from werkzeug.security import check_password_hash, generate_password_hash

load_dotenv(dotenv_path=os.path.join(os.path.dirname(__file__), ".env"))

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY")
if not app.secret_key or len(app.secret_key) < 32:
    raise RuntimeError("Set SECRET_KEY to a random value in the project’s .env file.")
production = os.environ.get("SECUREFIN_ENV") == "production"
app.permanent_session_lifetime = timedelta(minutes=20)
app.config.update(
    SESSION_COOKIE_NAME="securefin_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    # Set SESSION_COOKIE_SECURE=true in .env when the app is served over HTTPS/TLS
    SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE", "false").lower() == "true",
    MAX_CONTENT_LENGTH=16 * 1024,  # reject oversized requests
)

if production and not app.config["SESSION_COOKIE_SECURE"]:
    raise RuntimeError("Production requires SESSION_COOKIE_SECURE=true and HTTPS ingress.")

DB_NAME = os.environ.get("DATABASE_NAME", "securefin.db")
AUDIT_LOG_FILE = os.environ.get("AUDIT_LOG_FILE", "audit.log")
VALID_ROLES = ("Customer", "Support_Staff", "System_Admin")
RETIRED_DEMO_NAMES = {"cust_demo", "support_demo", "admin_demo"}
MAX_FAILED_ATTEMPTS = 5
LOCK_MINUTES = 10
MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 128
GENERIC_LOGIN_ERROR = "Invalid username or password, or the account is temporarily locked."
# Used to spend a similar amount of time for unknown usernames (prevents timing-based enumeration)
DUMMY_HASH = generate_password_hash(secrets.token_hex(16))
OTP_TTL_MINUTES = 5
OTP_MAX_ATTEMPTS = 5
RATE_LIMIT_MAX = 20  # POST attempts per client address per window
RATE_LIMIT_WINDOW_SECONDS = 300


def utc_now():
    return datetime.now(timezone.utc)


def sanitize_log_value(value, max_length=200):
    """Neutralise newlines/control characters so user input cannot forge log lines (log injection)."""
    text = re.sub(r"[\x00-\x1f\x7f]", "_", str(value))
    return text[:max_length]


def write_audit_log(event_type, actor, details):
    """Append-only audit log for authentication and authorisation events."""
    line = (
        f"{utc_now().isoformat()} | {sanitize_log_value(event_type)} | "
        f"actor={sanitize_log_value(actor)} | {sanitize_log_value(details, 300)}\n"
    )
    fd = os.open(AUDIT_LOG_FILE, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as log_file:
        log_file.write(line)
    if production:
        print(line, end="", flush=True)


def rate_limited(key):
    """Share sliding-window counters across workers using the same SQLite file."""
    now = time.time()
    with closing(get_db()) as conn, conn:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("DELETE FROM rate_attempts WHERE recorded_at <= ?", (
            now - RATE_LIMIT_WINDOW_SECONDS,
        ))
        count = conn.execute(
            "SELECT COUNT(*) FROM rate_attempts WHERE bucket = ?", (key,)
        ).fetchone()[0]
        if count >= RATE_LIMIT_MAX:
            return True
        conn.execute("INSERT INTO rate_attempts VALUES (?, ?)", (key, now))
    return False


def get_db():
    conn = sqlite3.connect(DB_NAME, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Create the required tables without provisioning demo users."""
    for path in (DB_NAME, AUDIT_LOG_FILE):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT, 0o600)
        try:
            os.fchmod(fd, 0o600)
        finally:
            os.close(fd)
    with closing(get_db()) as conn, conn:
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

        # One-time codes live on the server (hashed), never in the browser cookie
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS pending_logins (
                token TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                code_hash TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0
            )
            """
        )

        conn.executescript("""
            CREATE TABLE IF NOT EXISTS auth_sessions (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                expires_at REAL NOT NULL
            );
            CREATE INDEX IF NOT EXISTS auth_sessions_user ON auth_sessions(user_id);
            CREATE TABLE IF NOT EXISTS rate_attempts (
                bucket TEXT NOT NULL,
                recorded_at REAL NOT NULL
            );
            CREATE INDEX IF NOT EXISTS rate_attempts_bucket ON rate_attempts(bucket);
            CREATE INDEX IF NOT EXISTS rate_attempts_time ON rate_attempts(recorded_at);
        """)


def session_hash(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def revoke_session(conn):
    token = session.get("auth_token")
    if token:
        conn.execute("DELETE FROM auth_sessions WHERE token_hash = ?", (session_hash(token),))


def hash_code(code, token):
    """Keyed hash of the one-time code so the plaintext code is never stored."""
    key = app.secret_key.encode("utf-8")
    return hmac.new(key, f"{token}:{code}".encode("utf-8"), hashlib.sha256).hexdigest()


def deliver_code(address, code):
    """Deliver the verification code over SMTP with certificate validation."""
    username = os.environ.get("SMTP_USERNAME", "").strip()
    password = os.environ.get("SMTP_APP_PASSWORD", "").replace(" ", "")
    if not username or not password:
        raise ValueError("SMTP credentials have not been configured.")

    message = EmailMessage()
    message["From"] = username
    message["To"] = address
    message["Subject"] = "Your SecureFin verification code"
    message.set_content(
        f"Your SecureFin code is {code}. It expires in {OTP_TTL_MINUTES} minutes. "
        "If you did not try to sign in, you can ignore this message."
    )
    host = os.environ.get("SMTP_HOST", "smtp.gmail.com")
    port = int(os.environ.get("SMTP_PORT", "465"))
    with smtplib.SMTP_SSL(host, port, timeout=10, context=ssl.create_default_context()) as smtp:
        smtp.login(username, password)
        smtp.send_message(message)


def current_db_user():
    token = session.get("auth_token")
    if not token:
        return None
    with closing(get_db()) as conn:
        user = conn.execute(
            """SELECT u.* FROM auth_sessions s JOIN users u ON u.id = s.user_id
               WHERE s.token_hash = ? AND s.expires_at > ?""",
            (session_hash(token), time.time()),
        ).fetchone()
    if user and user["username"] not in RETIRED_DEMO_NAMES and user["role"] in VALID_ROLES:
        return user
    return None


def login_required(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        user = current_db_user()
        if not user:
            flash("Please sign in first.", "warning")
            return redirect(url_for("login"))
        return func(*args, **kwargs)
    return wrapper


def roles_required(*allowed_roles):
    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            user = current_db_user()
            if not user:
                flash("Please sign in first.", "warning")
                return redirect(url_for("login"))
            if user["role"] not in allowed_roles:
                write_audit_log(
                    "ACCESS_DENIED",
                    user["username"],
                    f"role={user['role']} attempted route={request.path}",
                )
                abort(403)
            return func(*args, **kwargs)
        return wrapper
    return decorator


def validate_password(password):
    if len(password) < MIN_PASSWORD_LENGTH:
        return f"Password must be at least {MIN_PASSWORD_LENGTH} characters long."
    if len(password) > MAX_PASSWORD_LENGTH:
        return f"Password must be at most {MAX_PASSWORD_LENGTH} characters long."
    if not re.search(r"[A-Z]", password) or not re.search(r"[a-z]", password):
        return "Password must include both uppercase and lowercase letters."
    if not re.search(r"\d", password) or not re.search(r"[^A-Za-z0-9]", password):
        return "Password must include at least one number and one symbol."
    return None


def csrf_token():
    """Per-session anti-CSRF token, embedded in every form."""
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_hex(32)
        session["_csrf_token"] = token
    return token


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def csrf_protect():
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        sent = request.form.get("csrf_token", "").encode("utf-8")
        expected = session.get("_csrf_token", "").encode("utf-8")
        if not expected or not secrets.compare_digest(sent, expected):
            write_audit_log("CSRF_FAILED", "anonymous", f"path={request.path}")
            abort(400)


@app.after_request
def set_security_headers(response):
    if production:
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self' 'unsafe-inline'; "
        "form-action 'self'; frame-ancestors 'none'; base-uri 'self'"
    )
    return response


@app.route("/")
def index():
    if current_db_user():
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


def valid_email(address):
    return len(address) <= 254 and bool(re.fullmatch(
        r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", address
    ))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not re.fullmatch(r"[a-zA-Z0-9_]{3,20}", username) or username.lower() in RETIRED_DEMO_NAMES:
            flash("Username must be 3-20 letters, numbers, or underscores.", "danger")
            return render_template("register.html")

        if not valid_email(email):
            flash("Please enter a valid email address.", "danger")
            return render_template("register.html")

        pw_error = validate_password(password)
        if pw_error:
            flash(pw_error, "danger")
            return render_template("register.html")

        try:
            with closing(get_db()) as conn, conn:
                conn.execute(
                    """
                    INSERT INTO users (username, email, password_hash, role, sample_balance)
                    VALUES (?, ?, ?, 'Customer', 'MYR 1,500.00')
                    """,
                    (username, email, generate_password_hash(password)),
                )
                conn.commit()
            write_audit_log("USER_REGISTERED", username, "role=Customer")
            flash("Account created as Customer. You can sign in now.", "success")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            write_audit_log("REGISTER_CONFLICT", username or "unknown", "duplicate username/email")
            flash("Unable to register with those details.", "danger")

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        if rate_limited(f"login:{request.remote_addr}"):
            write_audit_log("RATE_LIMITED", "anonymous", "too many login attempts from one address")
            abort(429)
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        with closing(get_db()) as conn, conn:
            user = conn.execute(
                "SELECT * FROM users WHERE username = ?", (username,)
            ).fetchone()

            if user and user["username"] in RETIRED_DEMO_NAMES:
                user = None
            if not user:
                check_password_hash(DUMMY_HASH, password)

            if user and user["locked_until"]:
                lock_dt = datetime.fromisoformat(user["locked_until"])
                if utc_now() < lock_dt:
                    write_audit_log("LOGIN_LOCKED", username, "account temporarily locked")
                    flash(GENERIC_LOGIN_ERROR, "danger")
                    return render_template("login.html")

            if user and check_password_hash(user["password_hash"], password):
                conn.execute(
                    "UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?",
                    (user["id"],),
                )
                conn.commit()

                # Second step: one-time code stored server-side as a keyed hash
                conn.execute("DELETE FROM pending_logins WHERE user_id = ?", (user["id"],))
                token = secrets.token_urlsafe(32)
                otp_code = f"{secrets.randbelow(1000000):06d}"
                expires = (utc_now() + timedelta(minutes=OTP_TTL_MINUTES)).isoformat()
                conn.execute(
                    "INSERT INTO pending_logins (token, user_id, code_hash, expires_at) VALUES (?, ?, ?, ?)",
                    (token, user["id"], hash_code(otp_code, token), expires),
                )
                revoke_session(conn)
                conn.commit()
                session.clear()
                try:
                    deliver_code(user["email"], otp_code)
                except (OSError, smtplib.SMTPException, ValueError):
                    conn.execute("DELETE FROM pending_logins WHERE token = ?", (token,))
                    conn.commit()
                    write_audit_log("OTP_DELIVERY_FAILED", username, "email delivery failed")
                    flash("Could not send a verification email. Please try again later.", "danger")
                    return render_template("login.html"), 503
                session["pending_token"] = token

                write_audit_log("LOGIN_STEP1_OK", username, "awaiting second verification step")
                return redirect(url_for("verify_code"))

            if user:
                attempts = user["failed_attempts"] + 1
                locked_until = None
                if attempts >= MAX_FAILED_ATTEMPTS:
                    locked_until = (utc_now() + timedelta(minutes=LOCK_MINUTES)).isoformat()
                    write_audit_log("ACCOUNT_LOCKED", username, f"failed_attempts={attempts}")
                conn.execute(
                    "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
                    (attempts, locked_until, user["id"]),
                )
                conn.commit()

            write_audit_log("LOGIN_FAILED", username or "unknown", "invalid credentials")
            flash(GENERIC_LOGIN_ERROR, "danger")

    return render_template("login.html")


@app.route("/verify-code", methods=["GET", "POST"])
def verify_code():
    token = session.get("pending_token")
    if not token:
        return redirect(url_for("login"))

    if request.method == "POST" and rate_limited(f"verify:{request.remote_addr}"):
        write_audit_log("RATE_LIMITED", "anonymous", "too many code attempts from one address")
        abort(429)

    with closing(get_db()) as conn, conn:
        if request.method == "POST":
            conn.execute("BEGIN IMMEDIATE")
        pending = conn.execute(
            "SELECT * FROM pending_logins WHERE token = ?", (token,)
        ).fetchone()

        if not pending or utc_now() > datetime.fromisoformat(pending["expires_at"]):
            conn.execute("DELETE FROM pending_logins WHERE token = ?", (token,))
            conn.commit()
            session.clear()
            flash("Verification code expired. Please sign in again.", "warning")
            return redirect(url_for("login"))

        if request.method == "POST":
            entered_code = request.form.get("code", "").strip()
            if secrets.compare_digest(hash_code(entered_code, token), pending["code_hash"]):
                user = conn.execute(
                    "SELECT * FROM users WHERE id = ?", (pending["user_id"],)
                ).fetchone()
                conn.execute("DELETE FROM pending_logins WHERE token = ?", (token,))
                session.clear()
                if not user or user["username"] in RETIRED_DEMO_NAMES:
                    return redirect(url_for("login"))
                auth_token = secrets.token_urlsafe(32)
                conn.execute("DELETE FROM auth_sessions WHERE expires_at <= ?", (time.time(),))
                conn.execute(
                    "INSERT INTO auth_sessions VALUES (?, ?, ?)",
                    (session_hash(auth_token), user["id"],
                     time.time() + app.permanent_session_lifetime.total_seconds()),
                )
                conn.commit()
                session.permanent = True
                session["auth_token"] = auth_token
                write_audit_log("LOGIN_SUCCESS", user["username"], f"role={user['role']}")
                return redirect(url_for("dashboard"))

            attempts = pending["attempts"] + 1
            write_audit_log("OTP_FAILED", f"user_id={pending['user_id']}", f"attempt={attempts}")
            if attempts >= OTP_MAX_ATTEMPTS:
                conn.execute("DELETE FROM pending_logins WHERE token = ?", (token,))
                conn.commit()
                session.clear()
                write_audit_log("OTP_LOCKOUT", f"user_id={pending['user_id']}", "too many wrong codes")
                flash("Too many incorrect codes. Please sign in again.", "danger")
                return redirect(url_for("login"))
            conn.execute(
                "UPDATE pending_logins SET attempts = ? WHERE token = ?", (attempts, token)
            )
            conn.commit()
            flash("Incorrect 6-digit code.", "danger")

    return render_template("verify_code.html")


@app.route("/dashboard", methods=["GET", "POST"])
@login_required
def dashboard():
    user = current_db_user()
    if not user:
        return redirect(url_for("login"))
    if request.method == "POST" and user["role"] != "System_Admin":
        write_audit_log("ACCESS_DENIED", user["username"], "role change requires System_Admin")
        abort(403)
    all_users = []

    with closing(get_db()) as conn, conn:
        if request.method == "POST":
            target_id = request.form.get("target_user_id", "").strip()
            new_role = request.form.get("new_role", "").strip()
            confirm_password = request.form.get("confirm_password", "")

            # Re-authentication check before sensitive role change
            if not check_password_hash(user["password_hash"], confirm_password):
                write_audit_log(
                    "REAUTH_FAILED",
                    user["username"],
                    f"attempted role change on user_id={target_id}",
                )
                flash("Re-authentication failed. Role was not changed.", "danger")
            elif new_role not in VALID_ROLES:
                flash("Invalid role selected.", "danger")
            elif not (target_id.isascii() and target_id.isdigit()):
                flash("Invalid user ID.", "danger")
            elif int(target_id) == user["id"]:
                write_audit_log("ROLE_CHANGE_REJECTED", user["username"], "attempted to change own role")
                flash("You cannot change your own role.", "danger")
            else:
                target = conn.execute(
                    "SELECT id, username, role FROM users WHERE id = ?", (target_id,)
                ).fetchone()
                if target:
                    conn.execute(
                        "UPDATE users SET role = ? WHERE id = ?", (new_role, target["id"])
                    )
                    conn.execute("DELETE FROM auth_sessions WHERE user_id = ?", (target["id"],))
                    conn.execute("DELETE FROM pending_logins WHERE user_id = ?", (target["id"],))
                    conn.commit()
                    write_audit_log(
                        "ROLE_CHANGED",
                        user["username"],
                        f"target={target['username']} old_role={target['role']} new_role={new_role}",
                    )
                    flash(f"Updated {target['username']} to {new_role}.", "success")
                else:
                    flash("User not found.", "danger")

        if user["role"] in ("System_Admin", "Support_Staff"):
            # No sample_balance here: least privilege
            all_users = conn.execute(
                "SELECT id, username, email, role, failed_attempts FROM users ORDER BY id"
            ).fetchall()

    recent_logs = []
    if user["role"] == "System_Admin" and os.path.exists(AUDIT_LOG_FILE):
        with open(AUDIT_LOG_FILE, "r", encoding="utf-8") as log_file:
            recent_logs = log_file.readlines()[-20:]

    return render_template(
        "dashboard.html",
        user=user,
        all_users=all_users,
        valid_roles=VALID_ROLES,
        recent_logs=recent_logs,
    )


@app.route("/support-only")
@roles_required("Support_Staff", "System_Admin")
def support_only():
    user = current_db_user()
    with closing(get_db()) as conn, conn:
        customers = conn.execute(
            "SELECT id, username, email, role FROM users WHERE role = 'Customer' ORDER BY id"
        ).fetchall()
    return render_template("dashboard.html", user=user, customers_view=customers, valid_roles=VALID_ROLES)


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    user = current_db_user()
    with closing(get_db()) as conn, conn:
        revoke_session(conn)
    session.clear()
    username = user["username"] if user else "unknown"
    write_audit_log("LOGOUT", username, "session cleared")
    flash("Signed out.", "info")
    return redirect(url_for("login"))


@app.errorhandler(400)
def bad_request(_error):
    return render_template("base.html", error_msg="400 Bad Request: the request could not be verified."), 400


@app.errorhandler(403)
def forbidden(_error):
    return render_template("base.html", error_msg="403 Forbidden: You do not have permission for this page."), 403


@app.errorhandler(404)
def not_found(_error):
    return render_template("base.html", error_msg="404 Not Found."), 404


@app.errorhandler(429)
def too_many_requests(_error):
    return render_template("base.html", error_msg="429 Too Many Requests: please wait a few minutes and try again."), 429


@app.errorhandler(500)
def server_error(_error):
    return render_template("base.html", error_msg="500 Internal Server Error. The incident has been recorded."), 500


@app.cli.command("create-staff")
@click.argument("role", type=click.Choice(["Support_Staff", "System_Admin"]))
def create_staff(role):
    """Create a staff account from the local command line."""
    username = click.prompt("Username").strip()
    email = click.prompt("Email").strip().lower()
    password = click.prompt("Password", hide_input=True, confirmation_prompt=True)
    if not re.fullmatch(r"[a-zA-Z0-9_]{3,20}", username) or username.lower() in RETIRED_DEMO_NAMES:
        raise click.ClickException("Choose a new username with 3–20 letters, digits or underscores.")
    if not valid_email(email):
        raise click.ClickException("Enter a valid email address.")
    error = validate_password(password)
    if error:
        raise click.ClickException(error)
    try:
        with closing(get_db()) as conn, conn:
            conn.execute(
                "INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)",
                (username, email, generate_password_hash(password), role),
            )
    except sqlite3.IntegrityError as exc:
        raise click.ClickException("That username or email is already in use.") from exc
    write_audit_log("STAFF_CREATED", "local_operator", f"username={username} role={role}")
    click.echo(f"Created {username} as {role}.")


init_db()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "5000")), debug=False)
