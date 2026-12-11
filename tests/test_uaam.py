"""Unit tests for the SecureFin UAAM prototype.

Easiest: open run_tests.py in Spyder and press Run.
Or run this file directly, or:  python -m unittest discover -s tests -v
Tests use a temporary database and audit log, so your real data is never touched.
"""
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

TMP = tempfile.mkdtemp()
os.environ["DATABASE_NAME"] = os.path.join(TMP, "test.db")
os.environ["AUDIT_LOG_FILE"] = os.path.join(TMP, "audit.log")
os.environ["SECRET_KEY"] = "unit-test-secret-key-not-for-production-0123456789abcdef"
try:
    _here = Path(__file__).resolve().parent.parent
except NameError:  # Spyder "Run cell" / "Run selection"
    _here = Path.cwd() if (Path.cwd() / "app.py").exists() else Path.cwd().parent
sys.path.insert(0, str(_here))

import app as uaam  # noqa: E402
from werkzeug.security import check_password_hash  # noqa: E402

ADMIN = ("test_admin", "AdminPass!234")
SUPPORT = ("test_support", "SupportPass!234")
CUSTOMER = ("test_customer", "CustomerPass!234")


def csrf_from(html):
    match = re.search(r'name="csrf_token" value="([^"]+)"', html)
    return match.group(1) if match else ""


def post_login(client, username, password):
    token = csrf_from(client.get("/login").get_data(as_text=True))
    return client.post(
        "/login", data={"username": username, "password": password, "csrf_token": token}
    )


def full_login(client, creds):
    """Complete sign-in using the code captured by the fake mail sender."""
    resp = post_login(client, *creds)
    assert resp.status_code == 302, "password step should redirect to /verify-code"
    page = client.get("/verify-code").get_data(as_text=True)
    code = uaam.deliver_code.call_args.args[1]
    return client.post(
        "/verify-code", data={"code": code, "csrf_token": csrf_from(page)}
    )


def db_user(username):
    with uaam.get_db() as conn:
        return conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()


class UAAMTestCase(unittest.TestCase):
    def setUp(self):
        for path in (uaam.DB_NAME, uaam.AUDIT_LOG_FILE):
            if os.path.exists(path):
                os.remove(path)
        uaam.init_db()
        with uaam.get_db() as conn:
            conn.executemany(
                """INSERT INTO users (username, email, password_hash, role, sample_balance)
                   VALUES (?, ?, ?, ?, ?)""",
                [
                    (name, f"{name}@example.com", uaam.generate_password_hash(password),
                     role, "MYR 4,820.50")
                    for (name, password), role in zip((CUSTOMER, SUPPORT, ADMIN), uaam.VALID_ROLES)
                ],
            )
        fake_mail = patch.object(uaam, "deliver_code")
        fake_mail.start()
        self.addCleanup(fake_mail.stop)
        uaam.app.config["TESTING"] = True
        self.client = uaam.app.test_client()


class RegistrationTests(UAAMTestCase):
    def test_weak_password_is_rejected(self):  # Threat T1 / ASVS 2.1.1
        token = csrf_from(self.client.get("/register").get_data(as_text=True))
        resp = self.client.post("/register", data={
            "username": "newuser", "email": "n@example.com", "password": "short1!", "csrf_token": token})
        self.assertIn("at least 12", resp.get_data(as_text=True))
        self.assertIsNone(db_user("newuser"))

    def test_registration_creates_customer_with_hashed_password(self):  # ASVS 2.4.1
        token = csrf_from(self.client.get("/register").get_data(as_text=True))
        password = "GoodPassword!2345"
        resp = self.client.post("/register", data={
            "username": "newuser", "email": "n@example.com", "password": password, "csrf_token": token})
        self.assertEqual(resp.status_code, 302)
        row = db_user("newuser")
        self.assertEqual(row["role"], "Customer")
        self.assertNotEqual(row["password_hash"], password)
        self.assertTrue(check_password_hash(row["password_hash"], password))


class AuthenticationTests(UAAMTestCase):
    def test_sql_injection_in_login_does_not_authenticate(self):  # Threat T3 / ASVS 5.3.4
        resp = post_login(self.client, "' OR '1'='1' --", "anything")
        self.assertEqual(resp.status_code, 200)
        self.assertIn(uaam.GENERIC_LOGIN_ERROR, resp.get_data(as_text=True))
        self.assertEqual(self.client.get("/dashboard").status_code, 302)

    def test_second_step_is_required_before_access(self):  # Threat T1, T2
        post_login(self.client, *CUSTOMER)
        self.assertEqual(self.client.get("/dashboard").status_code, 302)
        full_login(self.client, CUSTOMER)
        self.assertEqual(self.client.get("/dashboard").status_code, 200)

    def test_code_sent_to_registered_address_without_browser_disclosure(self):
        with patch.object(uaam.secrets, "randbelow", return_value=246813):
            response = post_login(self.client, *CUSTOMER)
        self.assertEqual(response.status_code, 302)
        uaam.deliver_code.assert_called_once_with("test_customer@example.com", "246813")
        with self.client.session_transaction() as browser_session:
            self.assertTrue(browser_session.get("pending_token"))
            self.assertNotIn("246813", repr(dict(browser_session)))
        page = self.client.get("/verify-code").get_data(as_text=True)
        self.assertNotIn("246813", page)

    def test_send_failure_stops_sign_in(self):
        uaam.deliver_code.side_effect = OSError("test mail server unavailable")
        response = post_login(self.client, *CUSTOMER)
        self.assertEqual(response.status_code, 503)
        with self.client.session_transaction() as browser_session:
            self.assertNotIn("pending_token", browser_session)
        with uaam.get_db() as conn:
            count = conn.execute("SELECT COUNT(*) FROM pending_logins").fetchone()[0]
        self.assertEqual(count, 0)

    def test_five_wrong_codes_force_new_login(self):  # Threat T2
        post_login(self.client, *CUSTOMER)
        for _ in range(5):
            page = self.client.get("/verify-code").get_data(as_text=True)
            self.client.post("/verify-code", data={"code": "abcdef", "csrf_token": csrf_from(page)})
        resp = self.client.get("/verify-code")
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(self.client.get("/dashboard").status_code, 302)

    def test_lockout_after_five_failed_passwords(self):  # Threat T1 / ASVS 2.2.1
        for _ in range(5):
            post_login(self.client, CUSTOMER[0], "WrongPassword!1")
        resp = post_login(self.client, *CUSTOMER)  # correct password, but account is locked
        self.assertEqual(resp.status_code, 200)
        self.assertIn(uaam.GENERIC_LOGIN_ERROR, resp.get_data(as_text=True))

    def test_same_message_for_unknown_user_and_wrong_password(self):  # Threat T6
        a = post_login(self.client, "no_such_user", "WrongPassword!1").get_data(as_text=True)
        b = post_login(self.client, CUSTOMER[0], "WrongPassword!1").get_data(as_text=True)
        self.assertIn(uaam.GENERIC_LOGIN_ERROR, a)
        self.assertIn(uaam.GENERIC_LOGIN_ERROR, b)

    def test_login_rate_limit_returns_429(self):  # Threat T1
        statuses = [post_login(self.client, "no_such_user", "x").status_code for _ in range(21)]
        self.assertEqual(statuses[:20], [200] * 20)
        self.assertEqual(statuses[20], 429)


class AccessControlTests(UAAMTestCase):
    def test_dashboard_requires_login(self):  # ASVS 4.1.1
        self.assertEqual(self.client.get("/dashboard").status_code, 302)

    def test_customer_gets_403_on_support_page(self):  # Threat T5
        full_login(self.client, CUSTOMER)
        self.assertEqual(self.client.get("/support-only").status_code, 403)

    def test_support_staff_never_see_balances(self):  # Least privilege
        full_login(self.client, SUPPORT)
        for path in ("/dashboard", "/support-only"):
            page = self.client.get(path).get_data(as_text=True)
            self.assertNotIn("4,820.50", page)
        self.assertEqual(self.client.get("/support-only").status_code, 200)

    def test_role_change_needs_reauthentication(self):  # Threat T5
        full_login(self.client, ADMIN)
        target = db_user("test_customer")["id"]
        token = csrf_from(self.client.get("/dashboard").get_data(as_text=True))
        data = {"target_user_id": str(target), "new_role": "Support_Staff", "csrf_token": token}
        resp = self.client.post("/dashboard", data={**data, "confirm_password": "wrong"})
        self.assertIn("Re-authentication failed", resp.get_data(as_text=True))
        self.assertEqual(db_user("test_customer")["role"], "Customer")
        self.client.post("/dashboard", data={**data, "confirm_password": ADMIN[1]})
        self.assertEqual(db_user("test_customer")["role"], "Support_Staff")

    def test_admin_cannot_change_own_role(self):
        full_login(self.client, ADMIN)
        token = csrf_from(self.client.get("/dashboard").get_data(as_text=True))
        resp = self.client.post("/dashboard", data={
            "target_user_id": str(db_user("test_admin")["id"]), "new_role": "Customer",
            "confirm_password": ADMIN[1], "csrf_token": token})
        self.assertIn("cannot change your own role", resp.get_data(as_text=True))
        self.assertEqual(db_user("test_admin")["role"], "System_Admin")


class WebSecurityTests(UAAMTestCase):
    def test_post_without_csrf_token_is_rejected(self):  # Threat T10 / ASVS 4.2.2
        resp = self.client.post("/login", data={"username": "test_customer", "password": CUSTOMER[1]})
        self.assertEqual(resp.status_code, 400)

    def test_security_headers_present(self):  # ASVS 14.4.x
        headers = self.client.get("/login").headers
        self.assertEqual(headers["X-Frame-Options"], "DENY")
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        self.assertIn("default-src 'self'", headers["Content-Security-Policy"])

    def test_session_cookie_flags(self):  # ASVS 3.4.x
        cookies = " ".join(self.client.get("/login").headers.getlist("Set-Cookie"))
        self.assertIn("HttpOnly", cookies)
        self.assertIn("SameSite=Lax", cookies)

    def test_logout_requires_post_and_ends_session(self):  # ASVS 3.3.1
        full_login(self.client, CUSTOMER)
        self.assertEqual(self.client.get("/logout").status_code, 405)
        token = csrf_from(self.client.get("/dashboard").get_data(as_text=True))
        self.assertEqual(self.client.post("/logout", data={"csrf_token": token}).status_code, 302)
        self.assertEqual(self.client.get("/dashboard").status_code, 302)

    def test_audit_log_neutralises_injected_lines(self):  # Threat T7 / ASVS 7.3.1
        post_login(self.client, "bob\n2099-01-01 | LOGIN_SUCCESS | actor=test_admin", "x")
        with open(uaam.AUDIT_LOG_FILE, encoding="utf-8") as handle:
            lines = handle.read().splitlines()
        self.assertTrue(lines)
        self.assertTrue(all(re.match(r"^\d{4}-\d{2}-\d{2}T", line) for line in lines))
        self.assertFalse(any(line.startswith("2099-") for line in lines))

    def test_passwords_never_written_to_audit_log(self):  # ASVS 7.1.1
        post_login(self.client, CUSTOMER[0], "SecretWrongPassword!9")
        with open(uaam.AUDIT_LOG_FILE, encoding="utf-8") as handle:
            self.assertNotIn("SecretWrongPassword!9", handle.read())


if __name__ == "__main__":
    # argv/exit settings let this file also run inside Spyder's IPython console
    unittest.main(argv=["ignored"], verbosity=2, exit=False)
