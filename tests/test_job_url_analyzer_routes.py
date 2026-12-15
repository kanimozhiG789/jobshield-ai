import os
import tempfile
import unittest
from unittest.mock import patch

os.environ["JOBSHIELD_DB_PATH"] = os.path.join(
    tempfile.mkdtemp(prefix="jobshield-url-tests-"), "test.db"
)

import app as app_module  # noqa: E402
from company_verifier import FetchError, UnsafeURLError  # noqa: E402
from extensions import db  # noqa: E402
from job_url_analyzer import JobExtractionError  # noqa: E402
from llm import OllamaError  # noqa: E402
from models import JobUrlAnalysis, User  # noqa: E402

CSRF = "test-csrf-token"

SCAM_TEXT = (
    "Job title: Work From Home Data Entry\n\n"
    "Company: QuickCash Ltd\n\n"
    "Earn thousands from home. A registration fee is required to start. "
    "Pay upfront via WhatsApp. No experience required. Contact us on Telegram."
)

BENIGN_TEXT = (
    "Job title: Backend Engineer\n\n"
    "Company: Example Corp\n\n"
    "We are hiring a backend engineer to build reliable services. "
    "Requirements: Python, SQL, Docker and three years of experience. "
    "Apply through our official careers portal."
)


def stub_details(**overrides):
    details = {
        "job_url": "https://jobs.example.com/role/1",
        "final_url": "https://jobs.example.com/role/1",
        "source_domain": "jobs.example.com",
        "job_title": "Backend Engineer",
        "company_name": "Example Corp",
        "job_location": "Springfield, IL",
        "salary": "USD 90000 - 120000 per year",
        "experience": "3+ years of experience",
        "skills": ["python", "sql", "docker"],
        "application_info": "https://jobs.example.com/role/1/apply",
        "job_description": (
            "We are hiring a backend engineer. Requirements: Python, SQL, Docker. "
            "A registration fee is requested after selection."
        ),
        "analysis_text": (
            "Job title: Backend Engineer\n\nCompany: Example Corp\n\n"
            "We are hiring a backend engineer. Requirements: Python, SQL, Docker. "
            "A registration fee is requested after selection."
        ),
        "fetched_at": "2026-01-01T00:00:00+00:00",
        "truncated": False,
        "status_code": 200,
    }
    details.update(overrides)
    return details


class JobUrlAnalyzerRouteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app_module.app.config.update(TESTING=True)
        with app_module.app.app_context():
            db.drop_all()
            db.create_all()
            cls.user_one = User(username="url_user", email="url@example.com")
            cls.user_one.set_password("password123")
            cls.user_two = User(username="url_other", email="urlother@example.com")
            cls.user_two.set_password("password123")
            db.session.add_all([cls.user_one, cls.user_two])
            db.session.commit()
            cls.user_one_id = cls.user_one.id
            cls.user_two_id = cls.user_two.id

    def setUp(self):
        with app_module.app.app_context():
            JobUrlAnalysis.query.delete()
            db.session.commit()

    def client_for(self, user_id=None):
        client = app_module.app.test_client()
        with client.session_transaction() as session:
            session["_csrf_token"] = CSRF
            if user_id is not None:
                session["_user_id"] = str(user_id)
                session["_fresh"] = True
        return client

    def test_requires_login(self):
        client = self.client_for()
        response = client.get("/job-url")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/login", response.headers["Location"])

    def test_authenticated_get_renders_page(self):
        client = self.client_for(self.user_one_id)
        response = client.get("/job-url")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Job URL Analyzer", response.data)
        self.assertIn(b"Job URL Analysis History", response.data)

    def test_post_requires_csrf(self):
        client = self.client_for(self.user_one_id)
        response = client.post(
            "/job-url",
            data={"job_url": "https://jobs.example.com/role/1", "csrf_token": "wrong"},
        )
        self.assertEqual(response.status_code, 400)
        with app_module.app.app_context():
            self.assertEqual(JobUrlAnalysis.query.count(), 0)

    def test_successful_analysis_saves_record_with_ml_output(self):
        client = self.client_for(self.user_one_id)
        with patch.object(app_module, "fetch_and_extract_job", return_value=stub_details()):
            with patch.object(
                app_module,
                "explain_url_analysis",
                return_value="This posting matches some warning rules. It is not proof of fraud.",
            ):
                response = client.post(
                    "/job-url",
                    data={"job_url": "https://jobs.example.com/role/1", "csrf_token": CSRF},
                )

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Backend Engineer", response.data)
        self.assertIn(b"Example Corp", response.data)
        self.assertIn(b"Possible upfront payment request detected", response.data)
        self.assertIn(b"AI Explanation", response.data)

        with app_module.app.app_context():
            record = JobUrlAnalysis.query.filter_by(user_id=self.user_one_id).one()
            self.assertEqual(record.job_url, "https://jobs.example.com/role/1")
            self.assertEqual(record.company_name, "Example Corp")
            self.assertEqual(record.job_title, "Backend Engineer")
            self.assertIn(record.risk_category, {"Low", "Moderate", "High"})
            self.assertIsInstance(record.score, float)
            self.assertIn("python", [s.lower() for s in record.skills()])
            self.assertTrue(record.warnings())
            self.assertIn("registration fee", record.description_text.lower())

    def test_missing_fields_display_not_available(self):
        details = stub_details(
            job_title=None,
            company_name=None,
            job_location=None,
            salary=None,
            experience=None,
            skills=[],
            application_info=None,
            job_description="A short public job note with enough readable text to analyse safely today.",
            analysis_text="A short public job note with enough readable text to analyse safely today.",
        )
        client = self.client_for(self.user_one_id)
        with patch.object(app_module, "fetch_and_extract_job", return_value=details):
            with patch.object(app_module, "explain_url_analysis", return_value="Short summary."):
                response = client.post(
                    "/job-url",
                    data={"job_url": "https://jobs.example.com/role/2", "csrf_token": CSRF},
                )

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Not available", response.data)

    def test_empty_extracted_content_shows_error_and_saves_nothing(self):
        client = self.client_for(self.user_one_id)
        with patch.object(
            app_module,
            "fetch_and_extract_job",
            side_effect=JobExtractionError("We could not read enough job details."),
        ):
            response = client.post(
                "/job-url",
                data={"job_url": "https://jobs.example.com/empty", "csrf_token": CSRF},
            )

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"could not read enough job details", response.data)
        with app_module.app.app_context():
            self.assertEqual(JobUrlAnalysis.query.count(), 0)

    def test_private_or_localhost_url_is_blocked(self):
        client = self.client_for(self.user_one_id)
        with patch.object(
            app_module,
            "fetch_and_extract_job",
            side_effect=UnsafeURLError("Private network blocked."),
        ):
            response = client.post(
                "/job-url",
                data={"job_url": "http://127.0.0.1/admin", "csrf_token": CSRF},
            )

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"blocked for safety", response.data)
        with app_module.app.app_context():
            self.assertEqual(JobUrlAnalysis.query.count(), 0)

    def test_http_403_is_reported_safely(self):
        client = self.client_for(self.user_one_id)
        with patch.object(
            app_module,
            "fetch_and_extract_job",
            side_effect=FetchError("The website returned HTTP 403.", status_code=403),
        ):
            response = client.post(
                "/job-url",
                data={"job_url": "https://jobs.example.com/blocked", "csrf_token": CSRF},
            )

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"HTTP 403", response.data)
        with app_module.app.app_context():
            self.assertEqual(JobUrlAnalysis.query.count(), 0)

    def test_ollama_unavailable_is_handled_gracefully(self):
        client = self.client_for(self.user_one_id)
        with patch.object(app_module, "fetch_and_extract_job", return_value=stub_details()):
            with patch.object(
                app_module,
                "explain_url_analysis",
                side_effect=OllamaError("Could not reach Ollama at http://localhost:11434."),
            ):
                response = client.post(
                    "/job-url",
                    data={"job_url": "https://jobs.example.com/role/1", "csrf_token": CSRF},
                )

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Could not reach Ollama", response.data)
        with app_module.app.app_context():
            record = JobUrlAnalysis.query.filter_by(user_id=self.user_one_id).one()
            self.assertIn("Ollama", record.explanation)

    def test_user_cannot_view_another_users_record(self):
        with app_module.app.app_context():
            record = JobUrlAnalysis(
                user_id=self.user_two_id,
                job_url="https://other.example/job",
                final_url="https://other.example/job",
                job_title="Secret Role",
                company_name="Other Corp",
                description_text="Other user record description.",
                result="No Strong Suspicious Pattern Detected",
                score=10.0,
                risk_category="Low",
            )
            db.session.add(record)
            db.session.commit()
            record_id = record.id

        client = self.client_for(self.user_one_id)
        response = client.get(f"/job-url/{record_id}")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/job-url", response.headers["Location"])
        self.assertNotIn(b"Secret Role", response.data)

    def test_history_only_shows_own_records(self):
        with app_module.app.app_context():
            db.session.add_all([
                JobUrlAnalysis(
                    user_id=self.user_one_id,
                    job_url="https://mine.example/job",
                    final_url="https://mine.example/job",
                    job_title="My Own Role",
                    company_name="Mine Corp",
                    description_text="My own description.",
                    result="No Strong Suspicious Pattern Detected",
                    score=12.0,
                    risk_category="Low",
                ),
                JobUrlAnalysis(
                    user_id=self.user_two_id,
                    job_url="https://theirs.example/job",
                    final_url="https://theirs.example/job",
                    job_title="Private Other Role",
                    company_name="Their Corp",
                    description_text="Their description.",
                    result="Suspicious Indicators Detected",
                    score=88.0,
                    risk_category="High",
                ),
            ])
            db.session.commit()

        client = self.client_for(self.user_one_id)
        response = client.get("/job-url")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"My Own Role", response.data)
        self.assertNotIn(b"Private Other Role", response.data)

    def test_user_can_view_own_saved_record(self):
        with app_module.app.app_context():
            record = JobUrlAnalysis(
                user_id=self.user_one_id,
                job_url="https://mine.example/job",
                final_url="https://mine.example/job",
                job_title="My Saved Role",
                company_name="Mine Corp",
                description_text="Saved description text for the record.",
                result="Suspicious Indicators Detected",
                score=75.0,
                risk_category="High",
                warnings_json='["Possible upfront payment request detected."]',
                positives_json='["A job title was clearly identified on the page."]',
                recommendations_json='["Check the official company website."]',
            )
            db.session.add(record)
            db.session.commit()
            record_id = record.id

        client = self.client_for(self.user_one_id)
        response = client.get(f"/job-url/{record_id}")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Saved Job URL Analysis", response.data)
        self.assertIn(b"My Saved Role", response.data)
        self.assertIn(b"Possible upfront payment request detected", response.data)

    def test_manual_fallback_analysis_saves_history_and_source(self):
        client = self.client_for(self.user_one_id)
        with patch.object(app_module, "explain_url_analysis", return_value="Manual explanation."):
            response = client.post(
                "/job-url",
                data={
                    "action": "analyze_manual",
                    "job_url": "https://jobs.example.com/blocked",
                    "job_description_manual": SCAM_TEXT,
                    "csrf_token": CSRF,
                },
            )

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Information provided manually by the user", response.data)
        self.assertIn(b"original website not independently verified", response.data)
        self.assertIn(b"Not available", response.data)
        self.assertIn(b"Possible upfront payment request detected", response.data)
        with app_module.app.app_context():
            record = JobUrlAnalysis.query.filter_by(user_id=self.user_one_id).one()
            self.assertEqual(record.source, "manual_fallback")
            self.assertEqual(record.job_url, "(manual description)")
            self.assertEqual(record.company_name, "QuickCash Ltd")
            self.assertEqual(record.job_title, "Work From Home Data Entry")
            self.assertTrue(record.description_text)
            self.assertTrue(record.warnings())

    def test_manual_fallback_empty_input_rejected(self):
        client = self.client_for(self.user_one_id)
        response = client.post(
            "/job-url",
            data={"action": "analyze_manual", "job_description_manual": "   ", "csrf_token": CSRF},
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"paste the job description text", response.data.lower())
        with app_module.app.app_context():
            self.assertEqual(JobUrlAnalysis.query.count(), 0)

    def test_manual_fallback_too_long_rejected(self):
        client = self.client_for(self.user_one_id)
        long_text = "A" * (app_module.MANUAL_JOB_TEXT_MAX + 1)
        response = client.post(
            "/job-url",
            data={"action": "analyze_manual", "job_description_manual": long_text, "csrf_token": CSRF},
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"too long", response.data.lower())
        with app_module.app.app_context():
            self.assertEqual(JobUrlAnalysis.query.count(), 0)

    def test_manual_fallback_requires_csrf(self):
        client = self.client_for(self.user_one_id)
        response = client.post(
            "/job-url",
            data={"action": "analyze_manual", "job_description_manual": SCAM_TEXT, "csrf_token": "wrong"},
        )
        self.assertEqual(response.status_code, 400)
        with app_module.app.app_context():
            self.assertEqual(JobUrlAnalysis.query.count(), 0)

    def test_manual_fallback_history_only_visible_to_owner(self):
        with app_module.app.app_context():
            db.session.add_all([
                JobUrlAnalysis(
                    user_id=self.user_one_id,
                    job_url="(manual description)",
                    final_url=None,
                    job_title=None,
                    company_name=None,
                    description_text=SCAM_TEXT,
                    result="Suspicious Indicators Detected",
                    score=80.0,
                    risk_category="High",
                    source="manual_fallback",
                ),
                JobUrlAnalysis(
                    user_id=self.user_two_id,
                    job_url="(manual description)",
                    final_url=None,
                    job_title="Other Manual",
                    company_name=None,
                    description_text="Other secret",
                    result="Suspicious Indicators Detected",
                    score=90.0,
                    risk_category="High",
                    source="manual_fallback",
                ),
            ])
            db.session.commit()

        client = self.client_for(self.user_one_id)
        response = client.get("/job-url")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Manual", response.data)
        self.assertNotIn(b"Other Manual", response.data)


class MlIntegrationTests(unittest.TestCase):
    def test_ml_flags_scam_text_and_returns_warnings(self):
        data = app_module.run_ml_analysis(SCAM_TEXT)
        self.assertIsInstance(data["score"], float)
        self.assertGreaterEqual(data["score"], 0.0)
        self.assertLessEqual(data["score"], 100.0)
        self.assertIn("prediction", data)
        self.assertIn("Possible upfront payment request detected.", data["warnings"])
        self.assertIn("Verify the recruiter through official company channels.", data["warnings"])
        self.assertTrue(data["checklist"])

    def test_ml_handles_benign_text(self):
        data = app_module.run_ml_analysis(BENIGN_TEXT)
        self.assertIsInstance(data["score"], float)
        self.assertEqual(data["warnings"], [])
        self.assertTrue(data["result"])


if __name__ == "__main__":
    unittest.main()
