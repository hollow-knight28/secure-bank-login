"""Security tests. Run: python -m unittest -v"""
import os
import re
import tempfile
import unittest

os.environ["BANK_DB"] = os.path.join(tempfile.mkdtemp(), "test.db")
import app as bank  # noqa: E402


def token(resp):
    return re.search(r'name="csrf_token" value="([^"]+)"', resp.text).group(1)


class SecurityTests(unittest.TestCase):
    def setUp(self):
        bank.ip_attempts.clear()
        db = bank.sqlite3.connect(bank.DB_PATH)
        db.execute("UPDATE users SET failed_count=0, locked_until=0")
        db.commit(); db.close()
        self.c = bank.app.test_client()
        self.t = token(self.c.get("/"))

    def login(self, u, p, t=None):
        return self.c.post("/", data={"csrf_token": t or self.t, "username": u, "password": p})

    def test_security_headers(self):
        r = self.c.get("/")
        self.assertIn("script-src 'self'", r.headers["Content-Security-Policy"])
        self.assertEqual(r.headers["X-Frame-Options"], "DENY")
        self.assertEqual(r.headers["Cache-Control"], "no-store")

    def test_post_without_csrf_rejected(self):
        r = self.c.post("/", data={"username": "demo", "password": "Demo@12345"})
        self.assertEqual(r.status_code, 400)

    def test_same_error_for_unknown_user_and_wrong_password(self):
        a = self.login("demo", "wrong").text
        b = self.login("nobody", "wrong").text
        self.assertIn(bank.GENERIC_ERROR, a)
        self.assertIn(bank.GENERIC_ERROR, b)

    def test_login_success_rotates_csrf_and_shows_dashboard(self):
        r = self.login("demo", "Demo@12345")
        self.assertEqual(r.status_code, 302)
        d = self.c.get("/dashboard")
        self.assertIn("Hello, Demo", d.text)
        self.assertEqual(self.c.post("/logout", data={"csrf_token": self.t}).status_code, 400)

    def test_dashboard_requires_login(self):
        self.assertEqual(self.c.get("/dashboard").status_code, 302)

    def test_lockout_after_5_failures(self):
        for _ in range(5):
            self.login("demo", "bad")
        bank.ip_attempts.clear()
        self.assertEqual(self.login("demo", "Demo@12345").status_code, 401)

    def test_ip_rate_limit(self):
        codes = [self.login("x", "y").status_code for _ in range(11)]
        self.assertEqual(codes[-1], 429)

    def test_sql_injection_does_not_log_in(self):
        self.assertEqual(self.login("demo' OR '1'='1", "x").status_code, 401)

    def test_register_weak_password_rejected_then_strong_accepted(self):
        data = {"csrf_token": self.t, "name": "Test User", "username": "tester1",
                "password": "password", "confirm": "password"}
        self.assertEqual(self.c.post("/register", data=data).status_code, 400)
        data["password"] = data["confirm"] = "Str0ng!Passw0rd"
        self.assertEqual(self.c.post("/register", data=data).status_code, 302)
        bank.ip_attempts.clear()
        self.assertEqual(self.login("tester1", "Str0ng!Passw0rd").status_code, 302)

    def test_inr_format(self):
        self.assertEqual(bank.format_inr(12456075), "₹1,24,560.75")


if __name__ == "__main__":
    unittest.main()
