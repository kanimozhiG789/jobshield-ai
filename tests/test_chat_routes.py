import os
import tempfile
import unittest
from unittest.mock import patch

os.environ["JOBSHIELD_DB_PATH"] = os.path.join(
    tempfile.mkdtemp(prefix="jobshield-chat-tests-"), "test.db"
)

import app as app_module  # noqa: E402
from extensions import db  # noqa: E402
from models import User  # noqa: E402

CSRF = "test-csrf-token"


class ChatRouteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app_module.app.config.update(TESTING=True)
        with app_module.app.app_context():
            db.create_all()
            user = User(username="chat_user", email="chat@example.com")
            user.set_password("password123")
            db.session.add(user)
            db.session.commit()
            cls.user_id = user.id

    def client_for(self, user_id=None):
        client = app_module.app.test_client()
        with client.session_transaction() as session:
            session["_csrf_token"] = CSRF
            if user_id is not None:
                session["_user_id"] = str(user_id)
                session["_fresh"] = True
        return client

    def post_chat(self, client, payload):
        return client.post("/chat", json=payload)

    def test_route_requires_login(self):
        client = self.client_for()
        response = self.post_chat(
            client,
            {"message": "Hello", "history": [], "job_context": "", "csrf_token": CSRF},
        )
        self.assertEqual(response.status_code, 302)
        self.assertIn("/login", response.headers["Location"])

    def test_invalid_csrf(self):
        client = self.client_for(self.user_id)
        response = self.post_chat(
            client,
            {"message": "Hello", "history": [], "job_context": "", "csrf_token": "wrong"},
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("CSRF", response.get_json()["error"])

    def test_empty_message(self):
        client = self.client_for(self.user_id)
        response = self.post_chat(
            client,
            {"message": "   ", "history": [], "job_context": "", "csrf_token": CSRF},
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("message", response.get_json()["error"].lower())

    def test_invalid_json_structure(self):
        client = self.client_for(self.user_id)
        response = client.post(
            "/chat",
            data="not json",
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("Invalid request body", response.get_json()["error"])

    def test_non_string_message(self):
        client = self.client_for(self.user_id)
        response = self.post_chat(
            client,
            {"message": {"text": "hi"}, "history": [], "job_context": "", "csrf_token": CSRF},
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("string", response.get_json()["error"].lower())

    def test_invalid_json_structure_non_dict(self):
        client = self.client_for(self.user_id)
        response = self.post_chat(client, ["hello"])
        self.assertEqual(response.status_code, 400)
        self.assertIn("Invalid request body", response.get_json()["error"])

    def test_message_too_long(self):
        client = self.client_for(self.user_id)
        response = self.post_chat(
            client,
            {"message": "a" * 2001, "history": [], "job_context": "", "csrf_token": CSRF},
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("too long", response.get_json()["error"].lower())

    def test_job_context_too_long_is_limited(self):
        client = self.client_for(self.user_id)
        long_context = "x" * (app_module.MAX_JOB_CONTEXT_LENGTH + 50)
        with patch.object(app_module, "chat_with_context", return_value="ok") as mock_chat:
            response = self.post_chat(
                client,
                {"message": "Hello", "history": [], "job_context": long_context, "csrf_token": CSRF},
            )
        self.assertEqual(response.status_code, 200)
        called_context = mock_chat.call_args.kwargs["job_context"]
        self.assertEqual(len(called_context), app_module.MAX_JOB_CONTEXT_LENGTH)
        self.assertTrue(called_context.startswith("x"))

    def test_valid_chat_response_uses_mocked_chat_with_context(self):
        client = self.client_for(self.user_id)
        history = [{"role": "user", "content": "Hi"}, {"role": "assistant", "content": "Hello"}]
        job_context = "Model result: Suspicious\nFraud-label score: 80%"
        with patch.object(app_module, "chat_with_context", return_value="Stay cautious.") as mock_chat:
            response = self.post_chat(
                client,
                {
                    "message": "  Is this risky?  ",
                    "history": history,
                    "job_context": job_context,
                    "csrf_token": CSRF,
                },
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json(), {"reply": "Stay cautious."})
        mock_chat.assert_called_once_with(
            user_message="Is this risky?",
            history=history,
            job_context=job_context,
        )

    def test_ollama_error_returns_503(self):
        client = self.client_for(self.user_id)
        with patch.object(app_module, "chat_with_context", side_effect=app_module.OllamaError("Ollama down")):
            response = self.post_chat(
                client,
                {"message": "Hello", "history": [], "job_context": "", "csrf_token": CSRF},
            )
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.get_json()["error"], "Ollama down")

    def test_unexpected_exception_returns_500(self):
        client = self.client_for(self.user_id)
        with patch.object(app_module, "chat_with_context", side_effect=RuntimeError("boom")):
            response = self.post_chat(
                client,
                {"message": "Hello", "history": [], "job_context": "", "csrf_token": CSRF},
            )
        self.assertEqual(response.status_code, 500)
        self.assertEqual(
            response.get_json()["error"],
            "Something went wrong. Please try again.",
        )


if __name__ == "__main__":
    unittest.main()
