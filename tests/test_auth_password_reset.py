import re
import unittest
from datetime import datetime, timedelta, timezone

from app import app, db
from models import PasswordResetToken, User


class AuthPasswordResetTests(unittest.TestCase):
    def setUp(self):
        app.config["TESTING"] = True
        app.config["SECRET_KEY"] = "test-secret"
        app.config["MAIL_SERVER"] = ""
        app.config["APP_BASE_URL"] = "http://localhost"
        app.config["PASSWORD_RESET_TOKEN_MINUTES"] = 30
        # Use isolated in-memory DB; dispose existing engine so we never touch the real DB file.
        self._orig_db_uri = app.config.get("SQLALCHEMY_DATABASE_URI")
        self.ctx = app.app_context()
        self.ctx.push()
        db.session.remove()
        db.engine.dispose()
        app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///:memory:"
        db.create_all()
        self.client = app.test_client()
        self.user = User(username="alice", email="alice@example.com")
        self.user.set_password("CorrectPass123!")
        db.session.add(self.user)
        db.session.commit()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        db.engine.dispose()
        app.config["SQLALCHEMY_DATABASE_URI"] = self._orig_db_uri
        self.ctx.pop()

    def _csrf(self, path):
        resp = self.client.get(path)
        html = resp.get_data(as_text=True)
        m = re.search(r'name="csrf_token" value="([^"]+)"', html)
        self.assertIsNotNone(m)
        return m.group(1)

    def _login(self, identifier, password):
        csrf = self._csrf("/login")
        return self.client.post(
            "/login",
            data={"csrf_token": csrf, "username": identifier, "password": password},
            follow_redirects=False,
        )

    def test_login_with_correct_username_password(self):
        resp = self._login("alice", "CorrectPass123!")
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/dashboard", resp.headers.get("Location", ""))

    def test_login_with_correct_email_password_case_insensitive(self):
        resp = self._login("ALICE@EXAMPLE.COM", "CorrectPass123!")
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/dashboard", resp.headers.get("Location", ""))

    def test_login_rejects_wrong_password(self):
        resp = self._login("alice", "WrongPass123!")
        self.assertEqual(resp.status_code, 200)
        self.assertIn("Invalid username/email or password.", resp.get_data(as_text=True))

    def test_login_with_username_case_insensitive_and_trimmed(self):
        resp = self._login("  ALICE  ", "CorrectPass123!")
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/dashboard", resp.headers.get("Location", ""))

    def test_login_rejects_unknown_user_generic_message(self):
        resp = self._login("missing@example.com", "WrongPass123!")
        self.assertEqual(resp.status_code, 200)
        self.assertIn("Invalid username/email or password.", resp.get_data(as_text=True))

    def test_existing_account_scrypt_hash_is_verifiable(self):
        # Simulates an existing registered account stored with Werkzeug scrypt hash.
        from werkzeug.security import generate_password_hash
        u = User(username="legacy", email="legacy@example.com", password_hash=generate_password_hash("LegacyPass123!"))
        db.session.add(u)
        db.session.commit()
        # Wrong password rejected (independent client).
        c_bad = app.test_client()
        r_bad = c_bad.get("/login")
        m_bad = re.search(r'name="csrf_token" value="([^"]+)"', r_bad.get_data(as_text=True))
        self.assertIsNotNone(m_bad)
        bad = c_bad.post("/login", data={"csrf_token": m_bad.group(1), "username": "legacy", "password": "WrongPass123!"}, follow_redirects=False)
        self.assertEqual(bad.status_code, 200)
        self.assertIn("Invalid username/email or password.", bad.get_data(as_text=True))
        # Correct password works for same scrypt-hashed account (independent client).
        c_ok = app.test_client()
        r_ok = c_ok.get("/login")
        m_ok = re.search(r'name="csrf_token" value="([^"]+)"', r_ok.get_data(as_text=True))
        self.assertIsNotNone(m_ok)
        ok = c_ok.post("/login", data={"csrf_token": m_ok.group(1), "username": "legacy@example.com", "password": "LegacyPass123!"}, follow_redirects=False)
        self.assertEqual(ok.status_code, 302)
        self.assertIn("/dashboard", ok.headers.get("Location", ""))

    def test_login_form_contract_and_submission_uses_username_password_fields(self):
        # Regression: browser form must submit username/password/csrf_token; handler must accept them.
        resp = self.client.get("/login")
        html = resp.get_data(as_text=True)
        self.assertIn('name="username"', html)
        self.assertIn('name="password"', html)
        self.assertIn('name="csrf_token"', html)
        csrf = re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)
        # Exact form-shaped POST (email identifier, as browser would submit)
        ok = self.client.post("/login", data={"csrf_token": csrf, "username": "alice@example.com", "password": "CorrectPass123!", "next": ""}, follow_redirects=False)
        self.assertEqual(ok.status_code, 302)
        self.assertIn("/dashboard", ok.headers.get("Location", ""))

    def test_real_db_existing_users_have_verifiable_password_hashes(self):
        # Read-only check: existing DB user hashes must be verifiable (never reset/changed).
        import os, sqlite3
        from werkzeug.security import check_password_hash
        db_path = os.path.join(os.path.dirname(__file__), "..", "instance", "jobshield.db")
        db_path = os.path.abspath(db_path)
        self.assertTrue(os.path.exists(db_path))
        con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        try:
            tables = {r[0] for r in con.execute("select name from sqlite_master where type='table'").fetchall()}
            if "users" not in tables:
                self.skipTest("Real DB has no users table/records; no existing user records to verify (DB preserved).") 
            rows = con.execute("select username,email,password_hash,is_admin from users order by id").fetchall()
        finally:
            con.close()
        if not rows:
            self.skipTest("Real DB has no existing user records to verify (DB preserved).") 
        for username, email, password_hash, is_admin in rows:
            self.assertTrue(username)
            self.assertTrue(email)
            self.assertIsInstance(password_hash, str)
            self.assertTrue(password_hash.startswith("scrypt:") or password_hash.startswith("pbkdf2:"))
            # Wrong password must return False (not raise) proving hash is compatible.
            self.assertFalse(check_password_hash(password_hash, "definitely-wrong-password"))

    def test_forgot_password_registered_email_creates_token_and_generic_message(self):
        app.config["MAIL_SERVER"] = "smtp.example.test"
        app.config["MAIL_DEFAULT_SENDER"] = "noreply@example.test"
        sent = {}
        def fake_send(to_email, reset_url):
            sent["to"] = to_email
            sent["url"] = reset_url
            return True
        import auth as auth_mod
        old = auth_mod._send_password_reset_email
        auth_mod._send_password_reset_email = fake_send
        try:
            csrf = self._csrf("/forgot-password")
            resp = self.client.post(
                "/forgot-password",
                data={"csrf_token": csrf, "email": "alice@example.com"},
                follow_redirects=True,
            )
        finally:
            auth_mod._send_password_reset_email = old
        body = resp.get_data(as_text=True)
        self.assertIn("If an account exists for that email, a password reset link has been sent.", body)
        # No account-enumerating or token-leaking content in UI response.
        self.assertNotIn("/reset-password/", body)
        self.assertNotIn("does not exist", body.lower())
        tokens = PasswordResetToken.query.filter_by(user_id=self.user.id).all()
        self.assertEqual(len(tokens), 1)
        self.assertIsNone(tokens[0].used_at)
        self.assertNotEqual(tokens[0].token_hash, "")
        self.assertEqual(sent["to"], "alice@example.com")
        self.assertIn("/reset-password/", sent["url"])

    def test_forgot_password_unknown_email_returns_same_generic_message_no_token(self):
        app.config["MAIL_SERVER"] = "smtp.example.test"
        app.config["MAIL_DEFAULT_SENDER"] = "noreply@example.test"
        csrf = self._csrf("/forgot-password")
        resp = self.client.post(
            "/forgot-password",
            data={"csrf_token": csrf, "email": "nobody@example.com"},
            follow_redirects=True,
        )
        body = resp.get_data(as_text=True)
        self.assertIn("If an account exists for that email, a password reset link has been sent.", body)
        self.assertEqual(PasswordResetToken.query.count(), 0)
        self.assertNotIn("does not exist", body.lower())
        self.assertNotIn("no account", body.lower())

    def test_forgot_password_smtp_failure_does_not_claim_sent_and_revokes_token(self):
        app.config["MAIL_SERVER"] = "smtp.example.test"
        app.config["MAIL_DEFAULT_SENDER"] = "noreply@example.test"
        import auth as auth_mod
        old = auth_mod._send_password_reset_email
        auth_mod._send_password_reset_email = lambda *_a, **_k: False
        try:
            csrf = self._csrf("/forgot-password")
            resp = self.client.post(
                "/forgot-password",
                data={"csrf_token": csrf, "email": "alice@example.com"},
                follow_redirects=True,
            )
        finally:
            auth_mod._send_password_reset_email = old
        body = resp.get_data(as_text=True).lower()
        self.assertIn("unable to send password reset email", body)
        self.assertNotIn("reset link has been sent", body)
        tokens = PasswordResetToken.query.filter_by(user_id=self.user.id).all()
        self.assertEqual(len(tokens), 1)
        self.assertIsNotNone(tokens[0].used_at)  # revoked because delivery failed

    def test_forgot_password_not_configured_shows_safe_error(self):
        app.config["MAIL_SERVER"] = ""
        app.config["MAIL_DEFAULT_SENDER"] = ""
        csrf = self._csrf("/forgot-password")
        resp = self.client.post(
            "/forgot-password",
            data={"csrf_token": csrf, "email": "alice@example.com"},
            follow_redirects=True,
        )
        body = resp.get_data(as_text=True).lower()
        self.assertIn("not configured", body)
        self.assertEqual(PasswordResetToken.query.count(), 0)

    def test_reset_password_valid_token_updates_password_and_invalidates_token(self):
        raw, rec = PasswordResetToken.create_for_user(self.user.id, ttl_minutes=30)
        db.session.add(rec)
        db.session.commit()
        csrf = self._csrf(f"/reset-password/{raw}")
        resp = self.client.post(
            f"/reset-password/{raw}",
            data={"csrf_token": csrf, "password": "NewPass123!", "confirm_password": "NewPass123!"},
            follow_redirects=False,
        )
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/login", resp.headers.get("Location", ""))
        db.session.refresh(self.user)
        self.assertTrue(self.user.check_password("NewPass123!"))
        self.assertFalse(self.user.check_password("CorrectPass123!"))
        self.assertIsNotNone(PasswordResetToken.query.first().used_at)
        self.assertEqual(self._login("alice", "CorrectPass123!").status_code, 200)
        self.assertEqual(self._login("alice", "NewPass123!").status_code, 302)

    def test_reset_password_expired_token_rejected(self):
        raw, rec = PasswordResetToken.create_for_user(self.user.id, ttl_minutes=30)
        rec.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        db.session.add(rec)
        db.session.commit()
        resp = self.client.get(f"/reset-password/{raw}", follow_redirects=True)
        self.assertIn("invalid or has expired", resp.get_data(as_text=True).lower())
        db.session.refresh(self.user)
        self.assertTrue(self.user.check_password("CorrectPass123!"))

    def test_reset_password_token_cannot_be_reused(self):
        raw, rec = PasswordResetToken.create_for_user(self.user.id, ttl_minutes=30)
        db.session.add(rec)
        db.session.commit()
        csrf = self._csrf(f"/reset-password/{raw}")
        first = self.client.post(
            f"/reset-password/{raw}",
            data={"csrf_token": csrf, "password": "NewPass123!", "confirm_password": "NewPass123!"},
            follow_redirects=False,
        )
        self.assertEqual(first.status_code, 302)

        # Second use should be rejected (GET redirects to forgot-password with generic expired message)
        resp = self.client.get(f"/reset-password/{raw}", follow_redirects=True)
        self.assertIn("invalid or has expired", resp.get_data(as_text=True).lower())

        # Ensure token cannot be used to change password again
        user = db.session.get(User, self.user.id)
        user.set_password("AnotherPass123!")
        db.session.commit()
        # POST directly with a fresh csrf from forgot-password page (token link itself is invalid now)
        csrf2 = self._csrf("/forgot-password")
        reuse_post = self.client.post(
            f"/reset-password/{raw}",
            data={"csrf_token": csrf2, "password": "HackedPass123!", "confirm_password": "HackedPass123!"},
            follow_redirects=True,
        )
        self.assertIn("invalid or has expired", reuse_post.get_data(as_text=True).lower())
        db.session.refresh(user)
        self.assertTrue(user.check_password("AnotherPass123!"))
        self.assertFalse(user.check_password("HackedPass123!"))

    def test_register_and_login_still_work(self):
        csrf = self._csrf("/register")
        resp = self.client.post(
            "/register",
            data={
                "csrf_token": csrf,
                "username": "newuser",
                "email": "newuser@example.com",
                "password": "RegisterPass123!",
                "confirm_password": "RegisterPass123!",
            },
            follow_redirects=False,
        )
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/login", resp.headers.get("Location", ""))
        login = self._login("newuser", "RegisterPass123!")
        self.assertEqual(login.status_code, 302)


if __name__ == "__main__":
    unittest.main()
