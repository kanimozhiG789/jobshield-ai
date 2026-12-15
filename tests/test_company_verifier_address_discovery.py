import unittest
from unittest.mock import patch

import company_verifier as cv


def page(url, html, status=200):
    return {
        "url": url,
        "status_code": status,
        "html": html.encode("utf-8") if isinstance(html, str) else html,
        "truncated": False,
        "content_type": "text/html",
        "checked_at": "2026-01-01T00:00:00+00:00",
    }


class AddressDiscoveryBlockedSiteTests(unittest.TestCase):
    def setUp(self):
        self._v = patch.object(cv, "validate_public_url", side_effect=lambda u: u)
        self._v.start()

    def tearDown(self):
        self._v.stop()

    def _blocked_fetch(self, failures, pages):
        def fake(url, timeout=None):
            if url in failures:
                raise failures[url]
            if url in pages:
                return pages[url]
            raise cv.FetchError("Unreachable in test.")
        return fake

    def test_403_uses_trusted_external_annual_report_address_without_verifying(self):
        annual_report = page(
            "https://reports.example.org/acme-annual-report-2025",
            """
            <html><head><title>Acme Corp Annual Report 2025</title></head>
            <body>
              <h1>Acme Corp Annual Report 2025</h1>
              <p>Registered Office: 1 Innovation Way, Dublin, Ireland.</p>
              <p>Corporate Office: 200 Market Street, San Francisco, CA, USA.</p>
            </body></html>
            """,
        )
        failures = {
            "https://www.acme.com/": cv.FetchError("The website returned HTTP 403.", status_code=403),
            "https://careers.acme.com/": cv.FetchError("The website returned HTTP 403.", status_code=403),
            "https://jobs.acme.com/": cv.FetchError("The website returned HTTP 403.", status_code=403),
            "https://acme.com/careers": cv.FetchError("The website returned HTTP 403.", status_code=403),
            "https://www.acme.com/contact": cv.FetchError("The website returned HTTP 403.", status_code=403),
            "https://www.acme.com/contact-us": cv.FetchError("The website returned HTTP 403.", status_code=403),
            "https://www.acme.com/about": cv.FetchError("The website returned HTTP 403.", status_code=403),
            "https://www.acme.com/about-us": cv.FetchError("The website returned HTTP 403.", status_code=403),
            "https://www.acme.com/investors": cv.FetchError("The website returned HTTP 403.", status_code=403),
            "https://www.acme.com/investor-relations": cv.FetchError("The website returned HTTP 403.", status_code=403),
            "https://www.acme.com/investors/faqs": cv.FetchError("The website returned HTTP 403.", status_code=403),
            "https://www.acme.com/investors/faq": cv.FetchError("The website returned HTTP 403.", status_code=403),
            "https://acme.com/contact": cv.FetchError("The website returned HTTP 403.", status_code=403),
            "https://acme.com/investors": cv.FetchError("The website returned HTTP 403.", status_code=403),
        }
        fetch = self._blocked_fetch(failures, {"https://reports.example.org/acme-annual-report-2025": annual_report})
        fake_ie = {
            "provider": "gemini_grounding",
            "configured": True,
            "status": "found",
            "matches": [],
            "grounding_metadata": {
                "grounding_chunks": [
                    {"uri": "https://reports.example.org/acme-annual-report-2025", "title": "Acme Corp Annual Report 2025"}
                ]
            },
        }
        with patch.object(cv, "_lookup_independent_evidence", return_value=fake_ie):
            result = cv.verify_company("Acme Corp", "https://www.acme.com/", fetch_func=fetch)

        self.assertEqual(result["status"], cv.STATUS_UNABLE)
        self.assertFalse(result.get("official_website_confirmed"))
        self.assertIsNone(result.get("official_website"))
        addresses = (result.get("contact_details") or {}).get("addresses") or []
        types = {a.get("office_type") for a in addresses}
        self.assertIn("Registered Office", types)
        self.assertIn("Corporate Office", types)
        for a in addresses:
            self.assertEqual(a.get("sources"), ["https://reports.example.org/acme-annual-report-2025"])
            self.assertTrue(a.get("evidence_text"))
            self.assertEqual(a.get("source_type"), "annual_report")
            self.assertTrue(a.get("company_identity_match"))
            self.assertIn(a.get("company_identity_confidence"), ("medium", "high"))
        loc = cv.build_location_reference(result)
        self.assertTrue(loc.get("available"))
        self.assertTrue(all((l.get("maps_url") or "").startswith("https://www.google.com/maps/search/?") for l in loc.get("locations", [])))
        self.assertTrue(all(l.get("source") == "https://reports.example.org/acme-annual-report-2025" for l in loc.get("locations", [])))

    def test_external_address_rejects_wrong_company(self):
        wrong = page(
            "https://reports.example.org/other-annual-report",
            """
            <html><head><title>OtherCorp Annual Report</title></head>
            <body><h1>OtherCorp Annual Report</h1>
            <p>Registered Office: 9 Wrong Road, Somewhere.</p></body></html>
            """,
        )
        failures = {u: cv.FetchError("403", status_code=403) for u in [
            "https://www.acme.com/", "https://careers.acme.com/", "https://jobs.acme.com/", "https://acme.com/careers",
            "https://www.acme.com/contact", "https://www.acme.com/contact-us", "https://www.acme.com/about",
            "https://www.acme.com/about-us", "https://www.acme.com/investors", "https://www.acme.com/investor-relations",
            "https://www.acme.com/investors/faqs", "https://www.acme.com/investors/faq", "https://acme.com/contact", "https://acme.com/investors",
        ]}
        fetch = self._blocked_fetch(failures, {"https://reports.example.org/other-annual-report": wrong})
        fake_ie = {"provider": "gemini_grounding", "configured": True, "status": "found", "matches": [], "grounding_metadata": {"grounding_chunks": [{"uri": "https://reports.example.org/other-annual-report", "title": "OtherCorp Annual Report"}]}}
        with patch.object(cv, "_lookup_independent_evidence", return_value=fake_ie):
            result = cv.verify_company("Acme Corp", "https://www.acme.com/", fetch_func=fetch)
        self.assertEqual(result["status"], cv.STATUS_UNABLE)
        self.assertEqual((result.get("contact_details") or {}).get("addresses") or [], [])
        loc = cv.build_location_reference(result)
        self.assertFalse(loc.get("available"))

    def test_external_address_rejects_inaccessible_source(self):
        failures = {u: cv.FetchError("403", status_code=403) for u in [
            "https://www.acme.com/", "https://careers.acme.com/", "https://jobs.acme.com/", "https://acme.com/careers",
            "https://www.acme.com/contact", "https://www.acme.com/contact-us", "https://www.acme.com/about",
            "https://www.acme.com/about-us", "https://www.acme.com/investors", "https://www.acme.com/investor-relations",
            "https://www.acme.com/investors/faqs", "https://www.acme.com/investors/faq", "https://acme.com/contact", "https://acme.com/investors",
            "https://reports.example.org/acme-annual-report-2025",
        ]}
        fetch = self._blocked_fetch(failures, {})
        fake_ie = {"provider": "gemini_grounding", "configured": True, "status": "found", "matches": [], "grounding_metadata": {"grounding_chunks": [{"uri": "https://reports.example.org/acme-annual-report-2025", "title": "Acme Corp Annual Report 2025"}]}}
        with patch.object(cv, "_lookup_independent_evidence", return_value=fake_ie):
            result = cv.verify_company("Acme Corp", "https://www.acme.com/", fetch_func=fetch)
        self.assertEqual(result["status"], cv.STATUS_UNABLE)
        self.assertEqual((result.get("contact_details") or {}).get("addresses") or [], [])

    def test_quota_exhaustion_reports_limitation_clearly(self):
        failures = {u: cv.FetchError("403", status_code=403) for u in [
            "https://www.acme.com/", "https://careers.acme.com/", "https://jobs.acme.com/", "https://acme.com/careers",
            "https://www.acme.com/contact", "https://www.acme.com/contact-us", "https://www.acme.com/about",
            "https://www.acme.com/about-us", "https://www.acme.com/investors", "https://www.acme.com/investor-relations",
            "https://www.acme.com/investors/faqs", "https://www.acme.com/investors/faq", "https://acme.com/contact", "https://acme.com/investors",
        ]}
        fetch = self._blocked_fetch(failures, {})
        fake_ie = {"provider": "gemini_grounding", "configured": True, "status": "unavailable", "matches": [], "grounding_metadata": {}, "note": "Google Search Grounding is unavailable because Gemini API quota/billing is not available right now. Independent web references were not used. Existing website checks still apply."}
        with patch.object(cv, "_lookup_independent_evidence", return_value=fake_ie):
            result = cv.verify_company("Acme Corp", "https://www.acme.com/", fetch_func=fetch)
        self.assertEqual(result["status"], cv.STATUS_UNABLE)
        self.assertFalse(result.get("official_website_confirmed"))
        msg = " ".join([result.get("status_reason") or ""] + (result.get("limitations") or [])).lower()
        self.assertTrue(("unavailable" in msg) or ("quota" in msg) or ("independent public-search" in msg))
        self.assertEqual((result.get("contact_details") or {}).get("addresses") or [], [])

    def test_ssrf_blocks_unsafe_external_address_source(self):
        failures = {u: cv.FetchError("403", status_code=403) for u in [
            "https://www.acme.com/", "https://careers.acme.com/", "https://jobs.acme.com/", "https://acme.com/careers",
            "https://www.acme.com/contact", "https://www.acme.com/contact-us", "https://www.acme.com/about",
            "https://www.acme.com/about-us", "https://www.acme.com/investors", "https://www.acme.com/investor-relations",
            "https://www.acme.com/investors/faqs", "https://www.acme.com/investors/faq", "https://acme.com/contact", "https://acme.com/investors",
        ]}
        seen = []

        def fake(url, timeout=None):
            seen.append(url)
            cv.validate_public_url(url)  # real boundary
            if url in failures:
                raise failures[url]
            raise cv.FetchError("no")

        fake_ie = {"provider": "gemini_grounding", "configured": True, "status": "found", "matches": [], "grounding_metadata": {"grounding_chunks": [{"uri": "http://127.0.0.1/annual-report", "title": "Acme Annual Report"}]}}
        # Use real URL validation for this test (setUp patched it to passthrough).
        self._v.stop()
        try:
            with patch.object(cv, "_lookup_independent_evidence", return_value=fake_ie):
                result = cv.verify_company("Acme Corp", "https://www.acme.com/", fetch_func=fake)
        finally:
            self._v.start()

        self.assertNotIn("http://127.0.0.1/annual-report", seen)
        self.assertEqual((result.get("contact_details") or {}).get("addresses") or [], [])
        self.assertNotEqual(result.get("status"), cv.STATUS_VERIFIED)


if __name__ == "__main__":
    unittest.main()
