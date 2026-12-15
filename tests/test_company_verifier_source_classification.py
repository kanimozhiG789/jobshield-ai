import unittest
from unittest.mock import patch

import company_verifier as cv


def page(url, html=b"<html></html>", status=200, content_type="text/html"):
    return {
        "url": url,
        "status_code": status,
        "html": html if isinstance(html, (bytes, bytearray)) else str(html).encode("utf-8"),
        "truncated": False,
        "content_type": content_type,
        "checked_at": "2026-01-01T00:00:00+00:00",
    }


class SourceClassificationTests(unittest.TestCase):
    def test_official_domain_and_subdomain_classified(self):
        self.assertTrue(cv._is_official_domain_url("https://careers.wipro.com/jobs", "https://www.wipro.com"))
        self.assertEqual(cv._classify_source_url("https://www.wipro.com/contact", official_url="https://www.wipro.com"), "Official contact page")
        self.assertEqual(cv._classify_source_url("https://careers.wipro.com/", official_url="https://www.wipro.com"), "Official careers page")
        self.assertEqual(cv._classify_source_url("https://investors.wipro.com/annual-report.pdf", content_type="application/pdf", official_url="https://www.wipro.com"), "Official investor PDF document")
        self.assertEqual(cv._classify_source_type("https://investors.wipro.com/annual-report.pdf", content_type="application/pdf"), "official_pdf_document")

    def test_external_url_not_classified_as_official(self):
        self.assertFalse(cv._is_official_domain_url("https://example.com/wipro-profile", "https://www.wipro.com"))
        self.assertEqual(cv._classify_source_url("https://example.com/wipro-profile", official_url="https://www.wipro.com"), "Official website page")

    def test_403_fallback_keeps_official_domain_source_labels(self):
        home = page("https://www.example.com/", "<html><head><title>Example Corp</title></head><body><h1>Example Corp</h1></body></html>")
        contact = page("https://www.example.com/contact", "<html><head><title>Contact Example Corp</title></head><body><p>Registered Office: 1 Main Street, Dublin, Ireland</p></body></html>")

        def fetch(url, timeout=None):
            if url == "https://www.example.com/":
                raise cv.FetchError("HTTP 403", status_code=403)
            if url == "https://www.example.com/contact":
                return contact
            if "careers" in url or "jobs." in url:
                raise cv.FetchError("not found", status_code=404)
            return home

        with patch.object(cv, "validate_public_url", side_effect=lambda u: u), \
             patch.object(cv, "_lookup_independent_evidence", return_value={"provider":"none","configured":False,"status":"not_configured","matches":[],"note":"","grounding_metadata":{}}):
            r = cv.verify_company("Example Corp", "https://www.example.com", fetch_func=fetch)

        labels = [s.get("label") for s in r.get("sources") or []]
        self.assertTrue(any("contact" in str(l).lower() for l in labels))
        self.assertTrue(any(s.get("origin") == "official_domain" for s in r.get("sources") or [] if "contact" in str(s.get("label"," ")).lower()))

    def test_search_result_url_not_trusted_without_safe_fetch(self):
        # grounded candidate points to unsafe/internal URL; must be ignored before fetch
        unsafe = "http://127.0.0.1/secret"
        calls = []

        def fake_fetch(url, timeout=None):
            calls.append(url)
            return page(url, "<html><head><title>Example Corp</title></head><body>Registered Office: 1 Main St, City</body></html>")

        independent = {
            "provider": "gemini_grounding",
            "configured": True,
            "status": "found",
            "matches": [],
            "grounding_metadata": {"grounding_chunks": [{"uri": unsafe, "title": "internal"}]},
        }
        details, sources = cv._discover_external_address_evidence("Example Corp", "https://example.com", fake_fetch, independent_evidence=independent)
        self.assertEqual(details["addresses"], [])
        self.assertEqual(sources, [])
        self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
