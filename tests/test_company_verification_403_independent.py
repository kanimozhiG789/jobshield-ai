
import os, unittest
from unittest.mock import patch
import company_verifier as cv

def page(url, html, status=200):
    return {"url": url, "status_code": status, "html": html.encode("utf-8"), "headers": {"content-type":"text/html"}, "error": None}

class CompanyVerification403IndependentTests(unittest.TestCase):
    def setUp(self):
        self._old = {k: os.environ.get(k) for k in ("GEMINI_API_KEY","TAVILY_API_KEY","COMPANY_VERIFY_SEARCH_PROVIDER","COMPANY_VERIFY_SEARCH_ENDPOINT","COMPANY_VERIFY_SEARCH_API_KEY")}
        for k in self._old: os.environ.pop(k, None)
        os.environ["COMPANY_VERIFY_SEARCH_PROVIDER"] = "tavily"
        os.environ["TAVILY_API_KEY"] = "test-key"

    def tearDown(self):
        for k,v in self._old.items():
            if v is None: os.environ.pop(k, None)
            else: os.environ[k]=v

    def test_403_uses_independent_source_urls_but_does_not_mark_verified(self):
        main_403 = cv.FetchError("The website returned HTTP 403.", status_code=403)
        annual = page("https://reports.example.org/tcs", '''
            <html><head><title>Tata Consultancy Services Annual Report</title></head>
            <body><h1>Tata Consultancy Services</h1>
            <p>Registered Office: TCS House, Raveline Street, Fort, Mumbai 400001, India.</p>
            <p>Corporate Office: TCS Banyan Park, Mumbai 400093, India.</p></body></html>''')
        def fetch(url, timeout=None):
            if url == "https://www.tcs.com/":
                raise main_403
            if url == "https://reports.example.org/tcs":
                return annual
            raise cv.FetchError("not found", status_code=404)
        tavily_payload = {
            "results":[{"title":"TCS Annual Report","url":"https://reports.example.org/tcs","content":"Tata Consultancy Services registered office Mumbai"}]
        }
        class Resp:
            status_code=200
            def json(self): return tavily_payload
        with patch.object(cv, "validate_public_url", side_effect=lambda u:u), \
             patch.object(cv.requests, "post", return_value=Resp()):
            r = cv.verify_company("Tata Consultancy Services", "https://www.tcs.com/", "Software Engineer", fetch_func=fetch)
        self.assertEqual(r["status"], cv.STATUS_UNABLE)
        self.assertTrue(r["primary_access_denied"])
        self.assertFalse(r.get("official_website_confirmed"))
        self.assertIsNone(r.get("official_website"))
        # independent references exist but are unverified/supporting references only
        self.assertEqual(r["independent_evidence"]["status"], "found")
        self.assertTrue(r["independent_evidence"]["matches"])
        self.assertTrue(all((m.get("evidence_category") == "third_party_reference") and ("unverified" in (m.get("note","").lower())) for m in r["independent_evidence"]["matches"]))
        # address evidence was fetched from real page, still unverified and does not upgrade status
        addrs = (r.get("contact_details") or {}).get("addresses") or []
        self.assertTrue(addrs)
        self.assertTrue(all(a.get("verification") == "unverified" for a in addrs))
        self.assertTrue(any("Registered Office" == a.get("office_type") for a in addrs))
        self.assertTrue(any("Corporate Office" == a.get("office_type") for a in addrs))
        # no duplicate addresses
        vals = [" ".join(a.get("value","").lower().split()) for a in addrs]
        self.assertEqual(len(vals), len(set(vals)))
        loc = cv.build_location_reference(r)
        self.assertTrue(loc["available"])
        self.assertTrue(all(l.get("maps_url","" ).startswith("https://www.google.com/maps/search/?api=1&query=") for l in loc.get("locations",[])))
        self.assertNotIn("Verified", r["status"])

    def test_snippet_like_unvalidated_reference_does_not_create_address(self):
        main_403 = cv.FetchError("The website returned HTTP 403.", status_code=403)
        def fetch(url, timeout=None):
            if url == "https://www.tcs.com/": raise main_403
            # relevant source URL exists in search results but cannot be fetched/validated
            if url == "https://reports.example.org/tcs-profile":
                raise cv.FetchError("not found", status_code=404)
            raise cv.FetchError("not found", status_code=404)
        # provider gives a relevant reference URL/snippet but page cannot be accessed/validated as address evidence
        tavily_payload = {"results":[{"title":"TCS profile","url":"https://reports.example.org/tcs-profile","content":"Tata Consultancy Services Registered Office: Fake Address 123"}]}
        class Resp:
            status_code=200
            def json(self): return tavily_payload
        with patch.object(cv, "validate_public_url", side_effect=lambda u:u), \
             patch.object(cv.requests, "post", return_value=Resp()):
            r = cv.verify_company("Tata Consultancy Services", "https://www.tcs.com/", fetch_func=fetch)
        self.assertEqual(r["status"], cv.STATUS_UNABLE)
        addrs = (r.get("contact_details") or {}).get("addresses") or []
        self.assertEqual(addrs, [])
        # reference may be recorded as unverified third-party reference only; never as verified/address evidence
        matches = r.get("independent_evidence", {}).get("matches", [])
        self.assertTrue(matches)
        self.assertTrue(all(m.get("evidence_category") == "third_party_reference" for m in matches))
        self.assertTrue(all("unverified" in (m.get("note","").lower()) for m in matches))
        self.assertFalse(any(m.get("verification") == "verified" for m in matches))
        loc = cv.build_location_reference(r)
        self.assertFalse(loc["available"])

    def test_unrelated_company_address_rejected(self):
        main_403 = cv.FetchError("The website returned HTTP 403.", status_code=403)
        unrelated = page("https://reports.example.org/other", '''
            <html><head><title>Other Corp Annual Report</title></head>
            <body><h1>Other Corp</h1>
            <p>Registered Office: 1 Other Way, Dublin, Ireland.</p></body></html>''')
        def fetch(url, timeout=None):
            if url == "https://www.tcs.com/": raise main_403
            if url == "https://reports.example.org/other": return unrelated
            raise cv.FetchError("not found", status_code=404)
        tavily_payload = {"results":[{"title":"Other Corp report","url":"https://reports.example.org/other","content":"Other Corp registered office"}]}
        class Resp:
            status_code=200
            def json(self): return tavily_payload
        with patch.object(cv, "validate_public_url", side_effect=lambda u:u), \
             patch.object(cv.requests, "post", return_value=Resp()):
            r = cv.verify_company("Tata Consultancy Services", "https://www.tcs.com/", fetch_func=fetch)
        addrs = (r.get("contact_details") or {}).get("addresses") or []
        self.assertEqual(addrs, [])
        self.assertEqual(r["status"], cv.STATUS_UNABLE)

    def test_technical_failure_not_marked_fraud(self):
        def fetch(url, timeout=None):
            raise cv.FetchError("Connection timed out.")
        with patch.object(cv, "validate_public_url", side_effect=lambda u:u), \
             patch.object(cv, "_lookup_independent_evidence", return_value={"provider":"none","configured":False,"status":"not_configured","matches":[],"note":"","grounding_metadata":{}}):
            r = cv.verify_company("Tata Consultancy Services", "https://www.tcs.com/", fetch_func=fetch)
        self.assertEqual(r["status"], cv.STATUS_UNABLE)
        self.assertNotEqual(r["status"], cv.STATUS_UNVERIFIED)
        self.assertIn("technical", r["status_reason"].lower())
        self.assertNotIn("fraud", r["status_reason"].lower())
        # limitation/reason should communicate technical limitation, not fraud
        lims = " ".join(r.get("limitations") or []).lower()
        self.assertTrue(("not proof" in lims) or ("technical limitation" in lims) or ("technical issue" in r["status_reason"].lower()))

if __name__ == "__main__":
    unittest.main()
