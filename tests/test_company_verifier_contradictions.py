import unittest
import company_verifier as cv

def page(url, html, status=200):
    return {"url": url, "status_code": status, "html": html.encode("utf-8") if isinstance(html, str) else html, "truncated": False, "content_type": "text/html", "checked_at": "2026-01-01T00:00:00+00:00"}

class ContradictionRegressionTests(unittest.TestCase):
    def test_blocked_page_is_not_accessible_evidence_or_conflict(self):
        # Microsoft-like case: HTTP 200 but bot-protection/blocked content
        blocked = page(
            "https://www.microsoft.com/",
            """<html><head><title>Your request has been blocked. This could be due to several reasons.</title></head>
            <body><h1>Your request has been blocked.</h1><p>This could be due to several reasons.</p></body></html>""",
            status=200,
        )
        def fetch(url, timeout=None):
            if "microsoft.com" in url:
                return blocked
            raise cv.FetchError("not found")

        r = cv.verify_company("Microsoft", "https://www.microsoft.com/", "Software Engineer", fetch_func=fetch)
        self.assertEqual(r["status"], cv.STATUS_UNABLE)
        self.assertFalse(r["official_website_confirmed"])
        # no false identity conflict from blocked-page text
        self.assertEqual(r["conflicts"], [])
        self.assertFalse(any("request has been blocked" in str(c).lower() for c in r["conflicts"]))
        # consistent access reporting
        self.assertIn(r["website_identity"].get("access_status"), ("blocked_page", "access_denied"))
        self.assertTrue(any(c.get("result") == "access_denied" for c in r["checks"]))
        # submitted candidate must not be reported as accessible
        submitted = r["candidates"][0]
        self.assertEqual(submitted["url"].rstrip('/'), "https://www.microsoft.com")
        self.assertFalse(submitted.get("accessible"))
        self.assertEqual(submitted.get("http_status"), 200)
        # no confirmed supporting evidence
        self.assertEqual(r.get("passed_checks"), [])
        self.assertFalse(any("conflict" == c.get("result") for c in r.get("failed_checks", [])))

    def test_generic_home_title_not_conflict_and_no_verified_without_corroboration(self):
        home = page("https://www.microsoft.com/en-in/", "<html><head><title>Home</title></head><body>Welcome</body></html>")
        careers = page("https://careers.microsoft.com/", "<html><head><title>Home</title></head><body>Find jobs</body></html>")
        def fetch(url, timeout=None):
            if url.startswith("https://www.microsoft.com"):
                return home
            if "careers.microsoft.com" in url:
                return careers
            raise cv.FetchError("no")
        r = cv.verify_company("Microsoft", "https://www.microsoft.com/", fetch_func=fetch)
        self.assertNotEqual(r["status"], cv.STATUS_VERIFIED)
        self.assertEqual(r["conflicts"], [])
        self.assertFalse(any("Home" in str(m.get("value")) for m in r["matching"]))

    def test_domain_alone_not_company_name_match(self):
        home = page("https://microsoft.com/", "<html><head><title>Welcome</title></head><body><p>Hello world</p></body></html>")
        def fetch(url, timeout=None):
            return home
        r = cv.verify_company("Microsoft", "https://microsoft.com/", fetch_func=fetch)
        self.assertNotEqual(r["status"], cv.STATUS_VERIFIED)
        self.assertFalse(any(m.get("value") == "microsoft.com" for m in r.get("matching", [])))
        self.assertFalse(any(c.get("label") == "Company identity evidence" and c.get("result") == "matched" for c in r.get("checks", [])))

    def test_careers_phone_is_unverified_and_garbage_filtered(self):
        home = page("https://acme.com/", """<html><head><title>Acme Corp</title></head>
            <body><h1>Acme Corp</h1><a href="/careers">Careers</a></body></html>""")
        careers = page("https://acme.com/careers", """<html><head><title>Acme Corp Careers</title></head>
            <body><p>Contact: +1 415-867-5309</p><p>Copyright 2024</p><p>Ref 12345</p></body></html>""")
        def fetch(url, timeout=None):
            if url == "https://acme.com/": return home
            if url == "https://acme.com/careers": return careers
            raise cv.FetchError("no")
        r = cv.verify_company("Acme Corp", "https://acme.com", fetch_func=fetch)
        phones = r.get("contact_info", {}).get("phones", [])
        self.assertIn("+1 415-867-5309", phones)
        self.assertFalse(any(p.strip() == "2024" or p.strip() == "12345" for p in phones))
        details = r.get("contact_details", {}).get("phones", [])
        self.assertTrue(details)
        self.assertTrue(all(d.get("verification") == "unverified" for d in details))

    def test_no_confirmed_evidence_means_not_verified(self):
        # reachable page but no identity/contact/careers evidence
        home = page("https://example.com/", "<html><head><title>Welcome</title></head><body><p>Nothing here.</p></body></html>")
        def fetch(url, timeout=None):
            return home
        r = cv.verify_company("Totally Unknown Co", "https://example.com/", fetch_func=fetch)
        self.assertNotEqual(r["status"], cv.STATUS_VERIFIED)
        self.assertEqual(r.get("passed_checks"), [])
        self.assertFalse(r.get("official_website_confirmed"))

if __name__ == '__main__':
    unittest.main()
