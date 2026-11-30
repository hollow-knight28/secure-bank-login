# Aurelia Bank — Secure Login Demo

A login page for a **fictional** bank, built as a web-security learning project.
Flask + SQLite backend, plain HTML/CSS/JS frontend. Not a real bank — do not deploy it as one.

**Pages:** sign in · open an account (with live password-strength meter) · dashboard
(balance, transactions, recent sign-in activity with failed-attempt warning, session countdown).
Supports light and dark mode automatically.

## Run locally

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

Open http://127.0.0.1:5000 and sign in with the demo account: `demo` / `Demo@12345`
(override with the `DEMO_PASSWORD` env var), or create your own account on the sign-up page.

> Open the app through `python app.py` — opening the `.html` files directly (or with Live Server)
> won't work, because Flask fills in the templates.

Run the security tests: `python -m unittest -v`

## Security controls implemented

| Threat | Control | Where |
|---|---|---|
| Password database leak | Salted scrypt hashes, never plaintext | `generate_password_hash` |
| Weak passwords | 10+ chars, upper/lower/number/symbol, can't contain the Customer ID | `password_problems` |
| SQL injection | Parameterised queries everywhere | all `db.execute(..., (params))` |
| Unnoticed account attacks | Every sign-in logged; dashboard shows recent failed attempts | `login_events` table |
| Brute force / credential stuffing | 5 failures → 15-min account lock (stored in DB); 10 attempts/min per IP | `users.locked_until`, `ip_rate_limited` |
| Username enumeration | Same generic error for every failure; dummy hash check for unknown users (equal timing) | `GENERIC_ERROR`, `DUMMY_HASH` |
| CSRF | Per-session token on every POST, constant-time compare; logout is POST-only | `csrf_protect` |
| Session fixation | Session cleared and CSRF token rotated on login | `login()` |
| Session theft | `HttpOnly`, `SameSite=Lax`, `Secure` in production; 10-min idle timeout | `app.config` |
| XSS | Jinja auto-escaping + strict CSP (no inline scripts/styles) | `security_headers` |
| Clickjacking | `frame-ancestors 'none'` + `X-Frame-Options: DENY` | `security_headers` |
| Sensitive data in cache | `Cache-Control: no-store` | `security_headers` |
| Downgrade to HTTP | HSTS (production only) | `security_headers` |
| Debugger RCE | `debug=False`, bound to 127.0.0.1 | `__main__` |

## Production checklist (not done here)
- Set `SECRET_KEY` and `FLASK_ENV_MODE=production`; serve behind HTTPS (e.g. Caddy/Nginx) with gunicorn
- PostgreSQL instead of SQLite; Redis for per-IP rate-limit state (in-memory resets on restart and doesn't work across workers)
- MFA (TOTP/WebAuthn), audit logging to a SIEM, password reset flow
