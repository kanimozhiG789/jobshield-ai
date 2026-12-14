import os
import tempfile
import unittest
from unittest.mock import patch

os.environ["JOBSHIELD_DB_PATH"] = os.path.join(
    tempfile.mkdtemp(prefix="jobshield-verification-tests-"), "test.db"
)

import app as app_module  # noqa: E402
from extensions import db  # noqa: E402
from models import CompanyVerification, User  # noqa: E402

CSRF = "test-csrf-token"


def stub_result(company_name="Acme Corp", status="Partially Verified"):
    return {
        "company_name": company_name,
        "submitted_url": "https://acme.com",
        "status": status,
        "status_reason": "Stub reason for testing.",
        "checked_at": "2026-01-01T00:00:00+00:00",
        "checked_display": "2026-01-01 00:00 UTC",
        "official_website": "https://acme.com",
        "domain": "acme.com",
        "careers_page": None,
        "contact_info": {
            "emails": ["info@acme.com"],
            "phones": ["+1 (309) 675-1000"],
            "addresses": ["123 Main Street, Springfield"],
        },
        "contact_details": {
            "emails": [{
                "value": "info@acme.com",
                "sources": ["https://acme.com"],
                "verification": "unverified",
            }],
            "phones": [{
                "value": "+1 (309) 675-1000",
                "sources": ["https://acme.com/contact"],
                "verification": "unverified",
            }],
            "addresses": [{
                "value": "123 Main Street, Springfield",
                "sources": ["https://acme.com"],
                "verification": "unverified",
            }],
        },
        "page": {},
        "job_check": {
            "result": "exact_listing_match",
            "detail": "An accessible individual job listing uses the exact title.",
            "source": "https://acme.com/jobs/1",
        },
        "checks": [],
        "matching": [],
        "conflicts": [],
        "candidates": [],
        "sources": [{"url": "https://acme.com", "label": "Website checked (HTTP 200)", "accessible": True}],
        "source_urls": ["https://acme.com"],
        "evidence_summary": "Stub",
        "truncated": False,
    }


class CompanyVerificationRouteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app_module.app.config.update(TESTING=True)
        with app_module.app.app_context():
            db.drop_all()
            db.create_all()
            cls.user_one = User(username="verify_user", email="verify@example.com")
            cls.user_one.set_password("password123")
            cls.user_two = User(username="other_user", email="other@example.com")
            cls.user_two.set_password("password123")
            db.session.add_all([cls.user_one, cls.user_two])
            db.session.commit()
            cls.user_one_id = cls.user_one.id
            cls.user_two_id = cls.user_two.id

    def setUp(self):
        with app_module.app.app_context():
            CompanyVerification.query.delete()
            db.session.commit()

    def client_for(self, user_id=None):
        client = app_module.app.test_client()
        with client.session_transaction() as session:
            session["_csrf_token"] = CSRF
            if user_id is not None:
                session["_user_id"] = str(user_id)
                session["_fresh"] = True
        return client

    def test_route_requires_login(self):
        client = self.client_for()
        response = client.get("/company-verification")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/login", response.headers["Location"])

    def test_authenticated_get_renders_page(self):
        client = self.client_for(self.user_one_id)
        response = client.get("/company-verification")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Company Verification", response.data)
        self.assertIn(b"Verification Status Guide", response.data)

    def test_post_requires_csrf(self):
        client = self.client_for(self.user_one_id)
        response = client.post(
            "/company-verification",
            data={"company_name": "Acme Corp", "csrf_token": "wrong"},
        )
        self.assertEqual(response.status_code, 400)

    def test_post_saves_record_and_shows_status(self):
        client = self.client_for(self.user_one_id)
        with patch.object(app_module, "verify_company", return_value=stub_result()):
            response = client.post(
                "/company-verification",
                data={
                    "company_name": "Acme Corp",
                    "official_url": "https://acme.com",
                    "job_title": "Software Engineer",
                    "csrf_token": CSRF,
                },
            )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Partially Verified", response.data)
        self.assertIn(b"Stub reason for testing.", response.data)
        self.assertIn(b"info@acme.com", response.data)
        self.assertIn(b"https://acme.com/contact", response.data)
        self.assertIn(b"Unverified", response.data)
        self.assertIn(b"Individual job listing with exact title found", response.data)
        self.assertIn(b"Company location", response.data)
        self.assertIn(b"View on Google Maps", response.data)
        self.assertIn(b"Google Maps location preview", response.data)
        self.assertIn(b"google.com/maps/search/", response.data)

        with app_module.app.app_context():
            record = CompanyVerification.query.filter_by(user_id=self.user_one_id).one()
            self.assertEqual(record.company_name, "Acme Corp")
            self.assertEqual(record.verification_status, "Partially Verified")
            self.assertIn("https://acme.com", record.sources())
            self.assertEqual(record.result()["status"], "Partially Verified")

    def test_post_without_address_shows_location_not_available(self):
        result = stub_result()
        result["contact_info"]["addresses"] = []
        result["contact_details"]["addresses"] = []
        client = self.client_for(self.user_one_id)
        with patch.object(app_module, "verify_company", return_value=result):
            response = client.post(
                "/company-verification",
                data={
                    "company_name": "Acme Corp",
                    "official_url": "https://acme.com",
                    "job_title": "",
                    "csrf_token": CSRF,
                },
            )

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Company location not available", response.data)
        self.assertNotIn(b"View on Google Maps", response.data)
        self.assertNotIn(b"Google Maps location preview", response.data)

    def test_post_encodes_special_characters_in_location_address(self):
        result = stub_result()
        address = "123 Main St & 5th Ave, Suite #4, New York, NY"
        result["contact_info"]["addresses"] = [address]
        result["contact_details"]["addresses"] = [{
            "value": address,
            "sources": ["https://acme.com/contact"],
            "verification": "unverified",
        }]
        client = self.client_for(self.user_one_id)
        with patch.object(app_module, "verify_company", return_value=result):
            response = client.post(
                "/company-verification",
                data={
                    "company_name": "Acme Corp",
                    "official_url": "https://acme.com",
                    "job_title": "",
                    "csrf_token": CSRF,
                },
            )

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"123 Main St &amp; 5th Ave, Suite #4, New York, NY", response.data)
        self.assertIn(
            b"123+Main+St+%26+5th+Ave%2C+Suite+%234%2C+New+York%2C+NY",
            response.data,
        )

    def test_private_url_is_blocked_and_saved_as_unable(self):
        client = self.client_for(self.user_one_id)
        response = client.post(
            "/company-verification",
            data={
                "company_name": "Internal Server",
                "official_url": "http://127.0.0.1/admin",
                "job_title": "",
                "csrf_token": CSRF,
            },
        )
        self.assertEqual(response.status_code, 200)
        with app_module.app.app_context():
            record = CompanyVerification.query.filter_by(
                user_id=self.user_one_id, company_name="Internal Server"
            ).one()
            self.assertEqual(record.verification_status, "Unable to Verify")
            self.assertIn("blocked", record.evidence_summary.lower())

    def test_invalid_url_is_saved_as_unable(self):
        client = self.client_for(self.user_one_id)
        response = client.post(
            "/company-verification",
            data={
                "company_name": "Broken URL Corp",
                "official_url": "not a real url",
                "job_title": "",
                "csrf_token": CSRF,
            },
        )
        self.assertEqual(response.status_code, 200)
        with app_module.app.app_context():
            record = CompanyVerification.query.filter_by(
                user_id=self.user_one_id, company_name="Broken URL Corp"
            ).one()
            self.assertEqual(record.verification_status, "Unable to Verify")

    def test_user_cannot_view_another_users_record(self):
        with app_module.app.app_context():
            record = CompanyVerification(
                user_id=self.user_two_id,
                company_name="Other Corp",
                submitted_url="https://other.example",
                verification_status="Unverified",
                evidence_summary="Other user's record.",
                source_urls="[]",
                result_json="{}",
            )
            db.session.add(record)
            db.session.commit()
            record_id = record.id

        client = self.client_for(self.user_one_id)
        response = client.get(f"/company-verification/{record_id}")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/company-verification", response.headers["Location"])

    def test_user_can_view_own_history_record(self):
        with patch.object(app_module, "verify_company", return_value=stub_result("History Corp", "Verified")):
            client = self.client_for(self.user_one_id)
            client.post(
                "/company-verification",
                data={
                    "company_name": "History Corp",
                    "official_url": "https://acme.com",
                    "job_title": "",
                    "csrf_token": CSRF,
                },
            )
        with app_module.app.app_context():
            record_id = CompanyVerification.query.filter_by(
                user_id=self.user_one_id, company_name="History Corp"
            ).one().id
        response = client.get(f"/company-verification/{record_id}")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Saved record", response.data)
        self.assertIn(b"History Corp", response.data)


if __name__ == "__main__":
    unittest.main()
