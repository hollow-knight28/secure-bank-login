# Aurelia Bank — Secure Login Demo

A login page for a **fictional** bank, built as a web-security learning project.
Flask backend + plain HTML/CSS/JS frontend. Not a real bank — do not deploy it as one.

## Run locally

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

Open http://127.0.0.1:5000 and sign in with the demo account: `demo` / `Demo@12345`
(override with the `DEMO_PASSWORD` env var).

## Security controls implemented

| Threat | Control | Where |
|---|---|---|
| Password database leak | Salted scrypt hashes, never plaintext | `generate_password_hash` |
| Brute force / credential stuffing | 5 failures → 15-min account lock; 10 attempts/min per IP | `failed_logins`, `ip_rate_limited` |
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
- Real database instead of the in-memory dict; Redis for rate-limit state (in-memory resets on restart and doesn't work across workers)
- MFA (TOTP/WebAuthn), audit logging to a SIEM, password reset flow
