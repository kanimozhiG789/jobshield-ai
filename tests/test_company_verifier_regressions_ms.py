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


class MicrosoftRegressionTests(unittest.TestCase):
    def test_malformed_phone_from_careers_page_not_extracted(self):
        careers = page(
            "https://careers.example.com/jobs",
            '''
            <html><head><title>Careers at Example Corp</title></head>
            <body>
              <h1>Careers at Example Corp</h1>
              <p>Job ID: 3479349-7421</p>
              <p>Call us: 3479349-7421</p>
            </body></html>
            ''',
        )
        info = cv.parse_page(careers)
        self.assertEqual(info.get("phones"), [])
        self.assertEqual((info.get("contact_details") or {}).get("phones"), [])

    def test_legit_contact_phone_kept_with_source_but_unverified(self):
        contact = page(
            "https://example.com/contact",
            '''
            <html><head><title>Contact Example Corp</title></head>
            <body>
              <h1>Contact Example Corp</h1>
              <p>Phone: +1 (425) 882-8080</p>
            </body></html>
            ''',
        )
        info = cv.parse_page(contact)
        self.assertIn("+1 (425) 882-8080", info.get("phones", []))
        phone = (info.get("contact_details") or {}).get("phones")[0]
        self.assertEqual(phone.get("sources"), ["https://example.com/contact"])
        self.assertEqual(phone.get("verification"), "unverified")

    def test_careers_page_number_not_treated_as_official_contact_automatically(self):
        careers = page(
            "https://careers.example.com/",
            '''
            <html><head><title>Careers - Example Corp</title></head>
            <body>
              <h1>Example Corp Careers</h1>
              <p>Call +1 (425) 882-8080</p>
            </body></html>
            ''',
        )
        info = cv.parse_page(careers)
        # No explicit contact/phone/tel/support label near number => not auto-accepted from careers page.
        self.assertEqual(info.get("phones"), [])

    def test_life_at_microsoft_title_is_not_identity_conflict(self):
        home = page(
            "https://www.microsoft.com/",
            '''
            <html><head><title>Microsoft ? AI, Cloud, Productivity, Computing, Gaming & Apps</title></head>
            <body><h1>Microsoft</h1></body></html>
            ''',
        )
        careers = page(
            "https://careers.microsoft.com/",
            '''
            <html><head><title>Life at Microsoft | Microsoft Careers</title>
            <meta property="og:site_name" content="Microsoft Careers"></head>
            <body><h1>Life at Microsoft</h1><p>Find jobs at Microsoft.</p></body></html>
            ''',
        )

        def fake_fetch(url, timeout=None):
            if url == "https://www.microsoft.com/":
                return home
            if url in ("https://careers.microsoft.com/", "https://www.microsoft.com/careers"):
                return careers
            raise cv.FetchError("not found", status_code=404)

        with patch.object(cv, "validate_public_url", side_effect=lambda u: u), \
             patch.object(cv, "_lookup_independent_evidence", return_value={"provider":"none","configured":False,"status":"not_configured","matches":[],"note":"","grounding_metadata":{}}):
            result = cv.verify_company("Microsoft Corporation", "https://www.microsoft.com/", fetch_func=fake_fetch)

        self.assertNotEqual(result.get("status"), cv.STATUS_UNVERIFIED)
        conflicts = result.get("conflicts") or []
        joined = " ".join(conflicts).lower()
        self.assertNotIn("life at microsoft", joined)
        self.assertFalse(any("careers" == c.lower().strip() for c in conflicts))

    def test_genuine_identity_conflict_still_detected(self):
        home = page(
            "https://contoso.example/",
            '''
            <html><head><title>Contoso Ltd - Official Site</title>
            <meta property="og:site_name" content="Contoso Ltd"></head>
            <body><h1>Contoso Ltd</h1><p>Welcome to Contoso Ltd.</p></body></html>
            ''',
        )
        with patch.object(cv, "validate_public_url", side_effect=lambda u: u), \
             patch.object(cv, "_lookup_independent_evidence", return_value={"provider":"none","configured":False,"status":"not_configured","matches":[],"note":"","grounding_metadata":{}}):
            result = cv.verify_company("Microsoft Corporation", "https://contoso.example/", fetch_func=lambda url, timeout=None: home)
        self.assertEqual(result.get("status"), cv.STATUS_UNVERIFIED)
        self.assertTrue(result.get("conflicts"))

    def test_tavily_filters_irrelevant_results_and_marks_discovery_only(self):
        os_env = {"COMPANY_VERIFY_SEARCH_PROVIDER": "tavily", "TAVILY_API_KEY": "tvly-test"}
        class Resp:
            status_code = 200
            def json(self):
                return {"results": [
                    {"title": "Random Blog", "url": "https://blog.example.com/post", "content": "Unrelated company story"},
                    {"title": "Microsoft Official Site", "url": "https://www.microsoft.com/", "content": "Microsoft official website"},
                ]}
        with patch.dict("os.environ", os_env, clear=False), \
             patch.object(cv, "validate_public_url", side_effect=lambda u: u), \
             patch.object(cv.requests, "post", return_value=Resp()):
            result = cv._lookup_independent_evidence("Microsoft Corporation", "https://www.microsoft.com/")
        self.assertEqual(result.get("status"), "found")
        matches = result.get("matches") or []
        self.assertEqual(len(matches), 1)
        m = matches[0]
        self.assertEqual(m.get("evidence_category"), "third_party_reference")
        self.assertEqual(m.get("evidence_type"), "search_discovery")
        self.assertEqual(m.get("identity_validation"), "unvalidated_third_party_reference")
        self.assertIn("unverified", (m.get("note") or "").lower())
        self.assertNotIn("blog.example.com", str(matches))

    def test_tavily_failure_and_gemini_fallback_preserved(self):
        # Gemini unavailable then Tavily fallback success
        gemini_unavailable = {
            "provider": "gemini_grounding", "configured": True, "status": "unavailable",
            "matches": [], "grounding_metadata": {}, "note": "quota exhausted",
        }
        class Resp:
            status_code = 200
            def json(self):
                return {"results": [{"title": "Acme", "url": "https://acme.example", "content": "Acme Corp official site"}]}
        with patch.dict("os.environ", {"COMPANY_VERIFY_SEARCH_PROVIDER":"auto","GEMINI_API_KEY":"g","TAVILY_API_KEY":"t"}, clear=False), \
             patch.object(cv, "_gemini_grounding_lookup", return_value=gemini_unavailable), \
             patch.object(cv, "validate_public_url", side_effect=lambda u: u), \
             patch.object(cv.requests, "post", return_value=Resp()):
            result = cv._lookup_independent_evidence("Acme Corp", "https://acme.example")
        self.assertEqual(result.get("provider"), "tavily")
        self.assertEqual(result.get("fallback_from"), "gemini_grounding")
        self.assertEqual(result.get("status"), "found")

        # Tavily failure is graceful
        class BadResp:
            status_code = 429
            def json(self):
                return {"error":"quota"}
        with patch.dict("os.environ", {"COMPANY_VERIFY_SEARCH_PROVIDER":"tavily","TAVILY_API_KEY":"t"}, clear=False), \
             patch.object(cv, "validate_public_url", side_effect=lambda u: u), \
             patch.object(cv.requests, "post", return_value=BadResp()):
            result = cv._lookup_independent_evidence("Acme Corp")
        self.assertEqual(result.get("status"), "unavailable")
        self.assertEqual(result.get("matches"), [])


if __name__ == "__main__":
    unittest.main()
