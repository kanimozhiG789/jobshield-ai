
import os
import tempfile
import unittest
from unittest.mock import patch

os.environ.setdefault("JOBSHIELD_DISABLE_MODEL_LOAD", "1")
os.environ["JOBSHIELD_DB_PATH"] = os.path.join(tempfile.mkdtemp(prefix="jobshield-maps-ui-"), "test.db")

import app as app_module  # noqa: E402
import company_verifier as cv
from extensions import db  # noqa: E402
from models import User  # noqa: E402

CSRF = "test-csrf-token"


def _fake_page(url, title, text, extra_html=""):
    return {
        "url": url,
        "status_code": 200,
        "final_url": url,
        "html": f"""<html><head><title>{title}</title><meta name="description" content="{title} official page"></head>
        <body><h1>{title}</h1><p>{text}</p>{extra_html}</body></html>""".encode("utf-8"),
        "headers": {"content-type": "text/html"},
        "error": None,
        "blocked_reason": None,
    }


class CompanyVerificationMapsUiTests(unittest.TestCase):
    def setUp(self):
        app_module.app.config["TESTING"] = True
        app_module.app.config["WTF_CSRF_ENABLED"] = False
        self.ctx = app_module.app.app_context()
        self.ctx.push()
        db.drop_all()
        db.create_all()
        user = User(username="tester", email="tester@example.com")
        user.set_password("Password123!")
        db.session.add(user)
        db.session.commit()
        self.user_id = user.id
        self.client = app_module.app.test_client()
        with self.client.session_transaction() as session:
            session["_csrf_token"] = CSRF
            session["_user_id"] = str(self.user_id)
            session["_fresh"] = True

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    def _post(self, company_name, website_url="https://example.com", job_title=""):
        return self.client.post("/company-verification", data={
            "company_name": company_name,
            "official_url": website_url,
            "job_title": job_title,
            "csrf_token": CSRF,
        }, follow_redirects=False)

    def test_valid_address_renders_maps_link_with_encoded_query(self):
        def fake_fetch(url, timeout=None):
            if url.rstrip('/') == "https://example.com":
                return _fake_page("https://example.com/", "Example Corp", "Example Corp official site.",
                                  extra_html='<p>Contact: hello@example.com</p><p>Registered Office: 123 Main St & 5th Ave, New York, NY 10001</p><a href="/careers">Careers</a>')
            if "careers" in url:
                return _fake_page("https://example.com/careers", "Careers - Example Corp", "Careers at Example Corp.")
            return _fake_page(url, "Example Corp", "Example Corp")

        with patch.object(cv, "fetch_page", side_effect=fake_fetch), \
             patch.object(cv, "validate_public_url", side_effect=lambda u: u), \
             patch.object(cv, "_lookup_independent_evidence", return_value={"provider":"none","configured":False,"status":"not_configured","matches":[],"note":"","grounding_metadata":{}}):
            resp = self._post("Example Corp")

        self.assertEqual(resp.status_code, 200)
        body = resp.data.decode("utf-8")
        self.assertIn("View on Google Maps", body)
        self.assertIn("https://www.google.com/maps/search/?api=1&amp;query=123+Main+St+%26+5th+Ave%2C+New+York%2C+NY+10001", body)
        self.assertIn("Registered office address", body)
        self.assertIn("Unverified/uncertain", body)

    def test_missing_address_shows_not_available_and_hides_maps_button(self):
        def fake_fetch(url, timeout=None):
            return _fake_page(url, "Example Corp", "Example Corp official site contact hello@example.com", extra_html='<a href="/careers">Careers</a>')
        with patch.object(cv, "fetch_page", side_effect=fake_fetch), \
             patch.object(cv, "validate_public_url", side_effect=lambda u: u), \
             patch.object(cv, "_lookup_independent_evidence", return_value={"provider":"none","configured":False,"status":"not_configured","matches":[],"note":"","grounding_metadata":{}}):
            resp = self._post("Example Corp")
        body = resp.data.decode("utf-8")
        self.assertIn("Address not available", body)
        self.assertNotIn("View on Google Maps", body)

    def test_separate_registered_and_corporate_addresses_displayed(self):
        def fake_fetch(url, timeout=None):
            if url.rstrip('/') == "https://example.com":
                return _fake_page("https://example.com/", "Example Corp", "Example Corp official site.",
                                  extra_html='<p>Registered Office: 1 Registered Way, Dublin, Ireland</p><p>Corporate Office: 200 Market Street, San Francisco, CA, USA</p><p>Contact: hello@example.com</p>')
            return _fake_page(url, "Example Corp", "Example Corp")
        with patch.object(cv, "fetch_page", side_effect=fake_fetch), \
             patch.object(cv, "validate_public_url", side_effect=lambda u: u), \
             patch.object(cv, "_lookup_independent_evidence", return_value={"provider":"none","configured":False,"status":"not_configured","matches":[],"note":"","grounding_metadata":{}}):
            resp = self._post("Example Corp")
        body = resp.data.decode("utf-8")
        self.assertIn("Registered office address", body)
        self.assertIn("Corporate office address", body)
        self.assertIn("1 Registered Way, Dublin, Ireland", body)
        self.assertIn("200 Market Street, San Francisco, CA, USA", body)
        self.assertGreaterEqual(body.count("View on Google Maps"), 2)


class CompanyVerificationMapsLogicTests(unittest.TestCase):
    def test_unverified_address_is_labeled_and_still_has_safe_map_url(self):
        result = {
            "contact_details": {
                "addresses": [{
                    "value": "500 Unknown Plaza, Springfield",
                    "sources": ["https://example.com/contact"],
                    "origin": "visible text",
                    "verification": "unverified",
                    "office_type": "Office",
                }]
            },
            "contact_info": {"addresses": ["500 Unknown Plaza, Springfield"]},
            "checks": [],
        }
        loc = cv.build_location_reference(result)
        self.assertTrue(loc["available"])
        self.assertEqual(loc["locations"][0]["verification"], "unverified")
        self.assertTrue(loc["locations"][0]["maps_url"].startswith("https://www.google.com/maps/search/?api=1&query="))
        self.assertIn("500+Unknown+Plaza", loc["locations"][0]["maps_url"])

    def test_missing_address_returns_no_map_link(self):
        loc = cv.build_location_reference({"contact_details": {"addresses": []}, "contact_info": {"addresses": []}, "checks": []})
        self.assertFalse(loc["available"])
        self.assertIsNone(loc["maps_url"])
        self.assertEqual(loc["locations"], [])

    def test_special_characters_are_url_encoded(self):
        url = cv.build_google_maps_search_url("Bldg #4, A&B Rd, Z?rich")
        self.assertIsNotNone(url)
        self.assertTrue(url.startswith("https://www.google.com/maps/search/?api=1&query="))
        self.assertNotIn(" ", url)
        self.assertNotIn("#4", url)
        self.assertIn("%26", url)

    def test_placeholder_and_invalid_addresses_return_no_map_url(self):
        self.assertIsNone(cv.build_google_maps_search_url("N/A"))
        self.assertIsNone(cv.build_google_maps_search_url("   "))
        self.assertIsNone(cv.build_google_maps_search_url("not available"))

    def test_map_url_is_fixed_google_host_and_safe(self):
        url = cv.build_google_maps_search_url("1600 Amphitheatre Parkway, Mountain View, CA")
        self.assertTrue(url.startswith("https://www.google.com/maps/search/?api=1&query="))
        self.assertTrue(cv._is_safe_google_maps_url(url))
        self.assertFalse(cv._is_safe_google_maps_url("javascript:alert(1)"))
        self.assertFalse(cv._is_safe_google_maps_url("https://evil.com/maps/search/?api=1&query=x"))
