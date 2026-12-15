import unittest
from unittest.mock import patch

import company_verifier as cv


def page(url, html, status=200, content_type="text/html"):
    return {
        "url": url,
        "status_code": status,
        "html": html.encode("utf-8") if isinstance(html, str) else html,
        "truncated": False,
        "content_type": content_type,
        "checked_at": "2026-01-01T00:00:00+00:00",
    }


class CompanyIdentityPriorityTests(unittest.TestCase):
    def test_wipro_marketing_heading_not_conflict(self):
        home = page(
            "https://www.wipro.com/",
            """
            <html><head><title>Wipro - Digital, Technology, Business Solutions</title>
            <meta name="description" content="Wipro delivers AI-powered digital transformation services.">
            </head>
            <body>
              <h1>Wipro</h1>
              <h2>AI-powered platforms for enterprise transformation</h2>
              <a href="/careers">Careers</a>
              <p>Contact: info@wipro.com</p>
              <p>Registered Office: Doddakannelli, Sarjapur Road, Bengaluru 560035, India</p>
            </body></html>
            """,
        )
        careers = page(
            "https://careers.wipro.com/",
            """
            <html><head><title>Careers at Wipro</title></head>
            <body><h1>Careers at Wipro</h1><p>Explore jobs.</p></body></html>
            """,
        )

        def fetch(url, timeout=None):
            if url in ("https://www.wipro.com/", "https://wipro.com/"):
                return home
            if "careers.wipro.com" in url or url.endswith("/careers"):
                return careers
            raise cv.FetchError("not found", status_code=404)

        with patch.object(cv, "validate_public_url", side_effect=lambda u: u), \
             patch.object(cv, "_lookup_independent_evidence", return_value={"provider":"none","configured":False,"status":"not_configured","matches":[],"note":"","grounding_metadata":{}}):
            r = cv.verify_company("Wipro", "https://www.wipro.com/", fetch_func=fetch)

        self.assertNotEqual(r.get("status"), cv.STATUS_UNVERIFIED)
        self.assertFalse(any("ai-powered" in str(c).lower() or "platform" in str(c).lower() for c in r.get("conflicts") or []))
        self.assertTrue(any(m.get("field") == "company_name" and "wipro" in str(m.get("value")).lower() for m in r.get("matching") or []))

    def test_zoho_product_name_not_conflict(self):
        home = page(
            "https://www.zoho.com/",
            """
            <html><head><title>Zoho | Cloud Software Suite for Businesses</title></head>
            <body>
              <h1>Zoho</h1>
              <div>Zoho CRM</div>
              <div>Zoho Books</div>
              <div>ManageEngine</div>
              <p>Run your entire business with Zoho.</p>
              <a href="/careers.html">Careers</a>
            </body></html>
            """,
        )
        careers = page("https://www.zoho.com/careers/", "<html><head><title>Zoho Careers</title></head><body><h1>Zoho Careers</h1></body></html>")

        def fetch(url, timeout=None):
            if url.rstrip('/') in ("https://www.zoho.com", "https://zoho.com"):
                return home
            if "careers" in url:
                return careers
            raise cv.FetchError("not found", status_code=404)

        with patch.object(cv, "validate_public_url", side_effect=lambda u: u), \
             patch.object(cv, "_lookup_independent_evidence", return_value={"provider":"none","configured":False,"status":"not_configured","matches":[],"note":"","grounding_metadata":{}}):
            r = cv.verify_company("Zoho", "https://www.zoho.com/", fetch_func=fetch)

        self.assertNotEqual(r.get("status"), cv.STATUS_UNVERIFIED)
        conflicts = " ".join(r.get("conflicts") or []).lower()
        self.assertNotIn("zoho crm", conflicts)
        self.assertNotIn("zoho books", conflicts)
        self.assertNotIn("manageengine", conflicts)
        self.assertFalse(r.get("status") == cv.STATUS_UNVERIFIED and conflicts)

    def test_real_identity_conflict_still_detected(self):
        home = page(
            "https://example.com/",
            """
            <html><head><title>Acme Corporation - Official Site</title>
            <script type="application/ld+json">{"@context":"https://schema.org","@type":"Organization","name":"Acme Corporation"}</script>
            </head><body><h1>Acme Corporation</h1><p>Welcome.</p></body></html>
            """,
        )
        with patch.object(cv, "validate_public_url", side_effect=lambda u: u), \
             patch.object(cv, "_lookup_independent_evidence", return_value={"provider":"none","configured":False,"status":"not_configured","matches":[],"note":"","grounding_metadata":{}}):
            r = cv.verify_company("Zoho Corporation", "https://example.com/", fetch_func=lambda url, timeout=None: home)
        self.assertEqual(r.get("status"), cv.STATUS_UNVERIFIED)
        self.assertTrue(any("acme" in str(c).lower() for c in r.get("conflicts") or []))


if __name__ == "__main__":
    unittest.main()
