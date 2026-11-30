"""
Aurelia Bank (fictional) — secure login demo.

A learning project showing common login-page security controls:
  - salted password hashing (scrypt via Werkzeug), stored in SQLite
  - strong password policy on sign-up
  - CSRF tokens on every POST form
  - brute-force protection (per-account lockout in DB + per-IP rate limit)
  - generic error messages + equal-time checks (no username enumeration)
  - session fixation protection (session cleared on login)
  - hardened session cookies (HttpOnly, SameSite, Secure in prod)
  - idle session timeout
  - login audit trail shown to the user (spot attacks on your account)
  - security headers (CSP, X-Frame-Options, nosniff, Referrer-Policy, HSTS)
  - parameterised SQL everywhere (no SQL injection)

NOT a real bank. Do not deploy as one.
"""

import os
import re
import secrets
import sqlite3
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta
from functools import wraps

from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

app = Flask(__name__)

# --- Config -----------------------------------------------------------------
IS_PROD = os.environ.get("FLASK_ENV_MODE") == "production"
DB_PATH = os.environ.get("BANK_DB", os.path.join(BASE_DIR, "bank.db"))

if IS_PROD:
    # Fail fast instead of running with insecure defaults.
    for var in ("SECRET_KEY", "DEMO_PASSWORD"):
        if not os.environ.get(var):
            raise RuntimeError(f"{var} must be set when FLASK_ENV_MODE=production")

app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)

if os.environ.get("TRUST_PROXY") == "1":
    # Behind exactly one reverse proxy (Caddy): trust its X-Forwarded-For /
    # X-Forwarded-Proto so request.remote_addr is the real client IP.
    # Without this, every visitor shares the proxy's IP and one attacker
    # could trip the per-IP rate limit for everyone. Never enable this when
    # the app is directly reachable — clients could then spoof their IP.
    from werkzeug.middleware.proxy_fix import ProxyFix
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,          # JS can't read the cookie (XSS)
    SESSION_COOKIE_SAMESITE="Lax",         # CSRF defence-in-depth
    SESSION_COOKIE_SECURE=IS_PROD,         # HTTPS-only cookie in production
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=10),  # idle timeout
)

MAX_FAILED_PER_ACCOUNT = 5
LOCKOUT_SECONDS = 15 * 60
IP_WINDOW_SECONDS = 60
MAX_ATTEMPTS_PER_IP = 10

USERNAME_RE = re.compile(r"^[a-z0-9_]{3,32}$")

# --- Database ---------------------------------------------------------------
SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY,
    username      TEXT UNIQUE NOT NULL,
    name          TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    account_no    TEXT UNIQUE NOT NULL,
    balance_paise INTEGER NOT NULL DEFAULT 0,
    failed_count  INTEGER NOT NULL DEFAULT 0,
    locked_until  REAL NOT NULL DEFAULT 0,
    created_at    TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS login_events (
    id         INTEGER PRIMARY KEY,
    username   TEXT NOT NULL,
    ip         TEXT NOT NULL,
    user_agent TEXT,
    success    INTEGER NOT NULL,
    ts         TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS transactions (
    id           INTEGER PRIMARY KEY,
    user_id      INTEGER NOT NULL REFERENCES users(id),
    description  TEXT NOT NULL,
    amount_paise INTEGER NOT NULL,      -- negative = debit
    ts           TEXT NOT NULL
);
"""


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def now_iso():
    return datetime.now().isoformat(timespec="seconds")


def new_account_no(db):
    while True:
        acc = "".join(secrets.choice("0123456789") for _ in range(12))
        if not db.execute("SELECT 1 FROM users WHERE account_no=?", (acc,)).fetchone():
            return acc


def init_db():
    with app.app_context():
        db = get_db()
        db.executescript(SCHEMA)
        if not db.execute("SELECT 1 FROM users WHERE username='demo'").fetchone():
            cur = db.execute(
                "INSERT INTO users (username, name, password_hash, account_no,"
                " balance_paise, created_at) VALUES (?,?,?,?,?,?)",
                ("demo", "Demo Customer",
                 generate_password_hash(os.environ.get("DEMO_PASSWORD", "Demo@12345")),
                 new_account_no(db), 12456075, now_iso()))
            uid = cur.lastrowid
            seed = [
                ("Salary — Acme Corp", 8500000, 1),
                ("Electricity bill", -184200, 3),
                ("Grocery store", -256040, 4),
                ("UPI transfer from R. Sharma", 150000, 6),
                ("Rent — November", -2200000, 9),
            ]
            for desc, amt, days_ago in seed:
                ts = (datetime.now() - timedelta(days=days_ago)).isoformat(timespec="seconds")
                db.execute("INSERT INTO transactions (user_id, description, amount_paise, ts)"
                           " VALUES (?,?,?,?)", (uid, desc, amt, ts))
        db.commit()


# --- Helpers ----------------------------------------------------------------
def format_inr(paise: int) -> str:
    """Indian digit grouping: 1,24,560.75"""
    sign = "-" if paise < 0 else ""
    rupees, p = divmod(abs(paise), 100)
    s = str(rupees)
    if len(s) > 3:
        head, tail = s[:-3], s[-3:]
        head = ",".join(re.findall(r"\d{1,2}", head[::-1]))[::-1]
        s = f"{head},{tail}"
    return f"{sign}₹{s}.{p:02d}"


app.jinja_env.filters["inr"] = format_inr
app.jinja_env.filters["mask"] = lambda acc: "•••• •••• " + acc[-4:]
app.jinja_env.filters["nicedate"] = (
    lambda ts: datetime.fromisoformat(ts).strftime("%d %b %Y, %I:%M %p"))


def password_problems(pw: str, username: str) -> list[str]:
    problems = []
    if len(pw) < 10:
        problems.append("at least 10 characters")
    if not re.search(r"[a-z]", pw):
        problems.append("a lowercase letter")
    if not re.search(r"[A-Z]", pw):
        problems.append("an uppercase letter")
    if not re.search(r"\d", pw):
        problems.append("a number")
    if not re.search(r"[^A-Za-z0-9]", pw):
        problems.append("a symbol")
    if username and username in pw.lower():
        problems.append("must not contain your Customer ID")
    return problems


def log_event(username: str, success: bool):
    db = get_db()
    db.execute("INSERT INTO login_events (username, ip, user_agent, success, ts)"
               " VALUES (?,?,?,?,?)",
               (username, request.remote_addr or "unknown",
                (request.user_agent.string or "")[:200], int(success), now_iso()))
    db.commit()


# Equal-time check for unknown usernames (prevents timing enumeration).
DUMMY_HASH = generate_password_hash(secrets.token_hex(16))

ip_attempts = defaultdict(deque)  # in-memory; use Redis in production


def ip_rate_limited(ip: str) -> bool:
    now = time.time()
    q = ip_attempts[ip]
    while q and now - q[0] > IP_WINDOW_SECONDS:
        q.popleft()
    if len(q) >= MAX_ATTEMPTS_PER_IP:
        return True
    q.append(now)
    return False


# --- CSRF -------------------------------------------------------------------
def get_csrf_token() -> str:
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return session["csrf_token"]


app.jinja_env.globals["csrf_token"] = get_csrf_token


@app.before_request
def csrf_protect():
    session.permanent = True
    if request.method == "POST":
        sent = request.form.get("csrf_token", "")
        expected = session.get("csrf_token", "")
        if not expected or not secrets.compare_digest(sent, expected):
            abort(400, "Invalid or missing CSRF token")


# --- Security headers -------------------------------------------------------
@app.after_request
def security_headers(resp):
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; frame-ancestors 'none'; form-action 'self'; "
        "base-uri 'none'"
    )
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if not request.path.startswith("/static/"):
        resp.headers["Cache-Control"] = "no-store"  # don't cache banking pages
    if IS_PROD:
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return resp


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            flash("Please sign in to continue.", "info")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


# --- Routes -----------------------------------------------------------------
GENERIC_ERROR = "Invalid Customer ID or password."


@app.route("/", methods=["GET", "POST"])
def login():
    if "user_id" in session:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        ip = request.remote_addr or "unknown"
        username = request.form.get("username", "").strip().lower()[:64]
        password = request.form.get("password", "")[:128]

        if ip_rate_limited(ip):
            flash("Too many attempts from your network. Please wait a minute.", "error")
            return render_template("login.html", username=username), 429

        db = get_db()
        user = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()

        if user and user["locked_until"] > time.time():
            check_password_hash(DUMMY_HASH, password)   # keep timing equal
            log_event(username, False)
            flash(GENERIC_ERROR, "error")
            return render_template("login.html", username=username), 401

        valid = check_password_hash(user["password_hash"] if user else DUMMY_HASH, password)

        if not (user and valid):
            if user:
                count = user["failed_count"] + 1
                locked_until = 0
                if count >= MAX_FAILED_PER_ACCOUNT:
                    locked_until, count = time.time() + LOCKOUT_SECONDS, 0
                db.execute("UPDATE users SET failed_count=?, locked_until=? WHERE id=?",
                           (count, locked_until, user["id"]))
                db.commit()
            log_event(username, False)
            app.logger.warning("Failed login for %r from %s", username, ip)
            flash(GENERIC_ERROR, "error")
            return render_template("login.html", username=username), 401

        # Remember the previous successful login to show on the dashboard.
        prev = db.execute("SELECT ts, ip FROM login_events WHERE username=? AND success=1"
                          " ORDER BY id DESC LIMIT 1", (username,)).fetchone()
        db.execute("UPDATE users SET failed_count=0, locked_until=0 WHERE id=?", (user["id"],))
        db.commit()
        log_event(username, True)

        session.clear()                                   # prevent session fixation
        session["user_id"] = user["id"]
        session["csrf_token"] = secrets.token_urlsafe(32)  # rotate token
        session["prev_login"] = dict(prev) if prev else None
        app.logger.info("Successful login for %r from %s", username, ip)
        return redirect(url_for("dashboard"))

    return render_template("login.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if "user_id" in session:
        return redirect(url_for("dashboard"))

    form = {"name": "", "username": ""}
    if request.method == "POST":
        if ip_rate_limited(request.remote_addr or "unknown"):
            flash("Too many requests. Please wait a minute.", "error")
            return render_template("register.html", form=form), 429

        name = request.form.get("name", "").strip()[:80]
        username = request.form.get("username", "").strip().lower()[:64]
        password = request.form.get("password", "")[:128]
        confirm = request.form.get("confirm", "")[:128]
        form = {"name": name, "username": username}

        errors = []
        if len(name) < 2:
            errors.append("Please enter your full name.")
        if not USERNAME_RE.match(username):
            errors.append("Customer ID must be 3–32 characters: lowercase letters, numbers or _.")
        problems = password_problems(password, username)
        if problems:
            errors.append("Password needs " + ", ".join(problems) + ".")
        if password != confirm:
            errors.append("Passwords do not match.")

        db = get_db()
        if not errors:
            try:
                db.execute(
                    "INSERT INTO users (username, name, password_hash, account_no,"
                    " balance_paise, created_at) VALUES (?,?,?,?,?,?)",
                    (username, name, generate_password_hash(password),
                     new_account_no(db), 0, now_iso()))
                db.commit()
            except sqlite3.IntegrityError:
                errors.append("That Customer ID is not available. Please choose another.")

        if errors:
            for e in errors:
                flash(e, "error")
            return render_template("register.html", form=form), 400

        flash("Account created. You can now sign in.", "success")
        return redirect(url_for("login"))

    return render_template("register.html", form=form)


@app.route("/dashboard")
@login_required
def dashboard():
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id=?", (session["user_id"],)).fetchone()
    if user is None:          # user deleted while logged in
        session.clear()
        return redirect(url_for("login"))
    txns = db.execute("SELECT * FROM transactions WHERE user_id=? ORDER BY ts DESC LIMIT 8",
                      (user["id"],)).fetchall()
    events = db.execute("SELECT * FROM login_events WHERE username=? ORDER BY id DESC LIMIT 6",
                        (user["username"],)).fetchall()
    failed_recent = sum(1 for e in events if not e["success"])
    return render_template("dashboard.html", user=user, txns=txns, events=events,
                           failed_recent=failed_recent,
                           prev_login=session.get("prev_login"))


@app.route("/logout", methods=["POST"])   # POST + CSRF: no logout-by-link
def logout():
    session.clear()
    flash("You have been signed out securely.", "success")
    return redirect(url_for("login"))


@app.errorhandler(400)
def bad_request(e):
    return render_template("error.html", code=400,
                           message="Your session expired or the request was invalid. "
                                   "Please go back and try again."), 400


@app.errorhandler(404)
def not_found(e):
    return render_template("error.html", code=404, message="Page not found."), 404


init_db()

if __name__ == "__main__":
    # Localhost only; debug OFF (the Werkzeug debugger is RCE if exposed).
    app.run(host="127.0.0.1", port=5000, debug=False)
