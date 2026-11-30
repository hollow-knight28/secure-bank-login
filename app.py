"""
Aurelia Bank (fictional) — secure login demo.

A learning project showing common login-page security controls:
  - salted password hashing (scrypt via Werkzeug)
  - CSRF tokens on every POST form
  - brute-force protection (per-account lockout + per-IP rate limit)
  - generic error messages (no username enumeration)
  - session fixation protection (session cleared on login)
  - hardened session cookies (HttpOnly, SameSite, Secure in prod)
  - idle session timeout
  - security headers (CSP, X-Frame-Options, nosniff, Referrer-Policy, HSTS)

NOT a real bank. Do not deploy as one.
"""

import os
import secrets
import time
from collections import defaultdict, deque
from datetime import timedelta
from functools import wraps

from flask import (Flask, abort, flash, redirect, render_template, request,
                   session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)

# --- Config -----------------------------------------------------------------
# Secret key must come from the environment in production; a random one per
# run is fine for local dev (it just logs everyone out on restart).
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)

IS_PROD = os.environ.get("FLASK_ENV_MODE") == "production"

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,          # JS can't read the cookie (XSS)
    SESSION_COOKIE_SAMESITE="Lax",         # basic CSRF defence-in-depth
    SESSION_COOKIE_SECURE=IS_PROD,         # HTTPS-only cookie in production
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=10),  # idle timeout
)

MAX_FAILED_PER_ACCOUNT = 5      # lock account after this many failures
LOCKOUT_SECONDS = 15 * 60
IP_WINDOW_SECONDS = 60
MAX_ATTEMPTS_PER_IP = 10        # per IP per minute

# --- Fake user store (would be a database in real life) ---------------------
USERS = {
    "demo": {
        "name": "Demo Customer",
        "password_hash": generate_password_hash(
            os.environ.get("DEMO_PASSWORD", "Demo@12345")),
        "account": "XXXX-XXXX-4821",
        "balance": "₹1,24,560.75",
    }
}
# Used to spend equal time on unknown usernames (prevents timing-based
# username enumeration).
DUMMY_HASH = generate_password_hash(secrets.token_hex(16))

# --- Brute-force tracking (in-memory; use Redis in production) --------------
failed_logins = defaultdict(lambda: {"count": 0, "locked_until": 0.0})
ip_attempts = defaultdict(deque)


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
    session.permanent = True  # enables PERMANENT_SESSION_LIFETIME timeout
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
    resp.headers["X-Frame-Options"] = "DENY"            # clickjacking
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Cache-Control"] = "no-store"          # don't cache banking pages
    if IS_PROD:
        resp.headers["Strict-Transport-Security"] = (
            "max-age=31536000; includeSubDomains")
    return resp


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user" not in session:
            flash("Please sign in to continue.", "info")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


# --- Routes -----------------------------------------------------------------
GENERIC_ERROR = "Invalid customer ID or password."


@app.route("/", methods=["GET", "POST"])
def login():
    if "user" in session:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        ip = request.remote_addr or "unknown"
        username = request.form.get("username", "").strip().lower()[:64]
        password = request.form.get("password", "")[:128]

        if ip_rate_limited(ip):
            flash("Too many attempts. Please wait a minute and try again.", "error")
            return render_template("login.html"), 429

        state = failed_logins[username]
        if state["locked_until"] > time.time():
            # Same generic message: don't reveal that the account exists.
            flash(GENERIC_ERROR, "error")
            app.logger.warning("Login attempt on locked account %r from %s", username, ip)
            return render_template("login.html"), 401

        user = USERS.get(username)
        pw_hash = user["password_hash"] if user else DUMMY_HASH
        valid = check_password_hash(pw_hash, password) and user is not None

        if not valid:
            state["count"] += 1
            if state["count"] >= MAX_FAILED_PER_ACCOUNT:
                state["locked_until"] = time.time() + LOCKOUT_SECONDS
                state["count"] = 0
            app.logger.warning("Failed login for %r from %s", username, ip)
            flash(GENERIC_ERROR, "error")
            return render_template("login.html"), 401

        failed_logins.pop(username, None)
        session.clear()                  # prevent session fixation
        session["user"] = username
        session["csrf_token"] = secrets.token_urlsafe(32)  # rotate token
        app.logger.info("Successful login for %r from %s", username, ip)
        return redirect(url_for("dashboard"))

    return render_template("login.html")


@app.route("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html", user=USERS[session["user"]])


@app.route("/logout", methods=["POST"])   # POST + CSRF: no logout-by-link
def logout():
    session.clear()
    flash("You have been signed out securely.", "info")
    return redirect(url_for("login"))


if __name__ == "__main__":
    # Bind to localhost only; debug OFF (the Werkzeug debugger is RCE if exposed).
    app.run(host="127.0.0.1", port=5000, debug=False)
