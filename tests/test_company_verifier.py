import os
import unittest
from unittest.mock import patch

import requests

import company_verifier as cv


class FakeResponse:
    def __init__(self, status, headers=None, body=b"", url=""):
        self.status_code = status
        self.headers = headers or {}
        self._body = body
        self.url = url

    def iter_content(self, chunk_size=8192):
        for index in range(0, len(self._body), chunk_size):
            yield self._body[index:index + chunk_size]

    def close(self):
        pass


def page(url, html, status=200):
    return {
        "url": url,
        "status_code": status,
        "html": html.encode("utf-8") if isinstance(html, str) else html,
        "truncated": False,
        "content_type": "text/html",
        "checked_at": "2026-01-01T00:00:00+00:00",
    }


def make_fetch(mapping, failures=None):
    failures = failures or {}

    def _fetch(url):
        if url in failures:
            raise failures[url]
        if url not in mapping:
            raise cv.FetchError("Unreachable in test.")
        return mapping[url]

    return _fetch


class SecurityTests(unittest.TestCase):
    def test_blocks_local_and_private_destinations(self):
        blocked = [
            "http://127.0.0.1/",
            "http://localhost/",
            "http://10.0.0.5/",
            "http://192.168.1.10/",
            "http://172.16.0.1/",
            "http://[::1]/",
            "http://169.254.169.254/latest/meta-data/",
            "http://0.0.0.0/",
            "file:///etc/passwd",
            "http://example.com:8080/",
            "http://user:pass@example.com/",
            "http://service.internal/",
        ]
        for url in blocked:
            with self.subTest(url=url):
                with self.assertRaises(cv.UnsafeURLError):
                    cv.validate_public_url(cv.normalize_url(url))

    def test_public_ip_is_allowed(self):
        self.assertEqual(
            cv.validate_public_url("http://93.184.216.34/"),
            "http://93.184.216.34/",
        )

    def test_well_known_nat64_addresses_use_embedded_ipv4_check(self):
        cv._check_ip("64:ff9b::c689:9629")
        with self.assertRaises(cv.UnsafeURLError):
            cv._check_ip("64:ff9b::7f00:1")

    def test_unsafe_redirect_is_blocked_before_following(self):
        responses = [
            FakeResponse(302, {"Location": "http://127.0.0.1/"}),
        ]
        with patch.object(cv, "_raw_get", side_effect=responses) as raw_get:
            with self.assertRaises(cv.UnsafeURLError):
                cv.fetch_page("http://93.184.216.34/")
        self.assertEqual(raw_get.call_count, 1)

    def test_safe_redirect_is_followed(self):
        responses = [
            FakeResponse(302, {"Location": "http://93.184.216.34/home"}),
            FakeResponse(200, {"Content-Type": "text/html"}, b"<html><title>OK</title></html>"),
        ]
        with patch.object(cv, "_raw_get", side_effect=responses) as raw_get:
            result = cv.fetch_page("http://93.184.216.34/")
        self.assertEqual(result["url"], "http://93.184.216.34/home")
        self.assertEqual(raw_get.call_count, 2)

    def test_connection_errors_are_reported_as_fetch_errors(self):
        with patch.object(cv, "_raw_get", side_effect=requests.ConnectionError("boom")):
            with self.assertRaises(cv.FetchError):
                cv.fetch_page("http://93.184.216.34/")

    def test_http_403_fetch_error_includes_status_code(self):
        with patch.object(cv, "_raw_get", return_value=FakeResponse(403, {"Content-Type": "text/html"})):
            with self.assertRaises(cv.FetchError) as caught:
                cv.fetch_page("http://93.184.216.34/")
        self.assertEqual(caught.exception.status_code, 403)


class LocationReferenceTests(unittest.TestCase):
    def test_google_maps_search_url_encodes_special_characters(self):
        address = "123 Main St & 5th Ave, Suite #4, New York, NY"
        url = cv.build_google_maps_search_url(address)

        self.assertEqual(
            url,
            "https://www.google.com/maps/search/?api=1&query="
            "123+Main+St+%26+5th+Ave%2C+Suite+%234%2C+New+York%2C+NY",
        )
        self.assertTrue(url.startswith("https://www.google.com/maps/search/?"))
        self.assertNotIn(" ", url)
        self.assertNotIn("#4", url)

    def test_google_maps_preview_url_is_fixed_host_and_encoded(self):
        url = cv.build_google_maps_preview_url("123 Main St & 5th Ave, New York")
        self.assertEqual(
            url,
            "https://www.google.com/maps?q=123+Main+St+%26+5th+Ave%2C+New+York&output=embed",
        )
        self.assertTrue(url.startswith("https://www.google.com/maps?"))

    def test_location_reference_uses_recorded_address_and_source(self):
        result = {
            "contact_details": {
                "addresses": [{
                    "value": "123 Main Street, Springfield",
                    "sources": ["https://acme.com/contact"],
                    "origin": "address element",
                }],
            },
            "contact_info": {"addresses": ["123 Main Street, Springfield"]},
        }
        location = cv.build_location_reference(result)

        self.assertTrue(location["available"])
        self.assertEqual(location["address"], "123 Main Street, Springfield")
        self.assertEqual(location["source"], "https://acme.com/contact")
        self.assertEqual(location["display"], "123 Main Street, Springfield")
        self.assertIn("google.com/maps/search/", location["maps_url"])
        self.assertIn("google.com/maps?", location["preview_url"])
        self.assertIn("not independent proof", location["note"].lower())

    def test_location_reference_prefers_structured_data_address(self):
        result = {
            "contact_details": {
                "addresses": [
                    {
                        "value": "PO Box 1, Old Office",
                        "sources": ["https://acme.com/contact"],
                        "origin": "address element",
                    },
                    {
                        "value": "1 Headquarters Plaza, New York, NY",
                        "sources": ["https://acme.com/about"],
                        "origin": "structured data address",
                    },
                ],
            },
        }
        location = cv.build_location_reference(result)

        self.assertTrue(location["available"])
        self.assertEqual(location["address"], "1 Headquarters Plaza, New York, NY")
        self.assertEqual(location["source"], "https://acme.com/about")

    def test_location_reference_falls_back_to_contact_info_for_saved_records(self):
        result = {
            "contact_info": {"addresses": ["456 Old Road, Boston, MA"]},
            "checks": [{
                "label": "Company address",
                "result": "found",
                "source": "https://acme.com/about",
            }],
        }
        location = cv.build_location_reference(result)

        self.assertTrue(location["available"])
        self.assertEqual(location["address"], "456 Old Road, Boston, MA")
        self.assertEqual(location["source"], "https://acme.com/about")
        self.assertIn("google.com/maps/search/", location["maps_url"])

    def test_location_reference_missing_or_placeholder_address_is_unavailable(self):
        for address in (None, "", "N/A", "unknown", "123"):
            with self.subTest(address=address):
                result = {
                    "contact_details": {"addresses": [{"value": address, "sources": []}]},
                    "contact_info": {"addresses": [address]},
                }
                location = cv.build_location_reference(result)
                self.assertFalse(location["available"])
                self.assertEqual(location["display"], "Company location not available")
                self.assertIsNone(location["maps_url"])
                self.assertIsNone(location["preview_url"])

    def test_location_reference_does_not_use_unsafe_source_url(self):
        result = {
            "contact_details": {
                "addresses": [{
                    "value": "789 Safe Street, Austin, TX",
                    "sources": ["javascript:alert(1)"],
                    "origin": "structured data",
                }],
            },
        }
        location = cv.build_location_reference(result)
        self.assertTrue(location["available"])
        self.assertIsNone(location["source"])


class VerificationStatusTests(unittest.TestCase):
    def setUp(self):
        self.validate_patch = patch.object(cv, "validate_public_url", side_effect=lambda url: url)
        self.validate_patch.start()
        self.addCleanup(self.validate_patch.stop)
        # Isolate from real .env provider keys/network; these tests cover website verification behavior.
        self._old_env = {k: os.environ.get(k) for k in ("GEMINI_API_KEY","TAVILY_API_KEY","COMPANY_VERIFY_SEARCH_PROVIDER","COMPANY_VERIFY_SEARCH_ENDPOINT","COMPANY_VERIFY_SEARCH_API_KEY")}
        for k in self._old_env:
            os.environ.pop(k, None)
        os.environ["COMPANY_VERIFY_SEARCH_PROVIDER"] = "none"
        self.addCleanup(self._restore_env)
        self.ie_patch = patch.object(cv, "_lookup_independent_evidence", return_value={
            "provider": "none", "configured": False, "status": "not_configured",
            "matches": [], "note": "Independent search provider not configured; no independent results were fabricated.",
            "grounding_metadata": {},
        })
        self.ie_patch.start()
        self.addCleanup(self.ie_patch.stop)

    def _restore_env(self):
        for k, v in self._old_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def test_valid_company_website_is_verified(self):
        home = page(
            "https://acme.com/",
            """
            <html><head><title>Acme Corp | Home</title>
            <meta property="og:site_name" content="Acme Corp"></head>
            <body><h1>Welcome to Acme Corp</h1>
            <p>Contact us at info@acme.com</p>
            <address>123 Main Street, Springfield</address>
            <a href="/careers">Careers</a></body></html>
            """,
        )
        careers = page(
            "https://acme.com/careers",
            """
            <html><head><title>Careers at Acme Corp</title></head>
            <body><h1>Open roles</h1><p>Software Engineer openings</p>
            <p>jobs@acme.com</p></body></html>
            """,
        )
        fetch = make_fetch({"https://acme.com/": home, "https://acme.com/careers": careers})
        result = cv.verify_company("Acme Corp", "https://acme.com", "Software Engineer", fetch_func=fetch)

        self.assertEqual(result["status"], cv.STATUS_VERIFIED)
        self.assertEqual(result["official_website"], "https://acme.com/")
        self.assertEqual(result["careers_page"], "https://acme.com/careers")
        self.assertIn("info@acme.com", result["contact_info"]["emails"])
        self.assertTrue(result["contact_info"]["addresses"])
        email_detail = result["contact_details"]["emails"][0]
        self.assertEqual(email_detail["verification"], "unverified")
        self.assertIn("https://acme.com/", email_detail["sources"])
        self.assertEqual(result["job_check"]["result"], "terms_only")
        self.assertIn("not independently confirmed", result["job_check"]["detail"].lower())
        self.assertTrue(any(source["accessible"] for source in result["sources"]))

    def test_reachable_but_unrelated_website_is_unverified(self):
        home = page(
            "https://unrelated-widgets.com/",
            """
            <html><head><title>Unrelated Widgets LLC</title>
            <meta property="og:site_name" content="Unrelated Widgets LLC"></head>
            <body><h1>Unrelated Widgets</h1><p>We sell widgets.</p></body></html>
            """,
        )
        fetch = make_fetch({"https://unrelated-widgets.com/": home})
        result = cv.verify_company("Acme Corp", "https://unrelated-widgets.com", fetch_func=fetch)

        self.assertEqual(result["status"], cv.STATUS_UNVERIFIED)
        self.assertIsNone(result["official_website"])
        self.assertTrue(result["conflicts"])
        self.assertIn("reachable website alone", result["status_reason"].lower())

    def test_unavailable_website_is_unable_to_verify(self):
        fetch = make_fetch({}, {"https://down.example/": cv.FetchError("Could not connect.")})
        result = cv.verify_company("Down Example", "https://down.example", fetch_func=fetch)

        self.assertEqual(result["status"], cv.STATUS_UNABLE)
        self.assertIsNone(result["official_website"])
        self.assertTrue(result["checks"])

    def test_invalid_url_is_unable_to_verify_without_fetching(self):
        def fetch(_url):
            raise AssertionError("No fetch should run for an invalid URL.")

        result = cv.verify_company("Acme Corp", "not a valid url", fetch_func=fetch)
        self.assertEqual(result["status"], cv.STATUS_UNABLE)
        self.assertIn("could not be checked", result["status_reason"].lower())

    def test_missing_careers_page_is_partially_verified(self):
        home = page(
            "https://acme.com/",
            """
            <html><head><title>Acme Corp</title>
            <meta property="og:site_name" content="Acme Corp"></head>
            <body><h1>Acme Corp</h1><p>Welcome.</p></body></html>
            """,
        )
        fetch = make_fetch({"https://acme.com/": home})
        result = cv.verify_company("Acme Corp", "https://acme.com", "Data Analyst", fetch_func=fetch)

        self.assertEqual(result["status"], cv.STATUS_PARTIALLY)
        self.assertIsNone(result["careers_page"])
        self.assertEqual(result["job_check"]["result"], "no_careers_page")
        self.assertTrue(any(check["label"] == "Careers page" for check in result["checks"]))

    def test_conflicting_company_information_is_unverified(self):
        home = page(
            "https://betabank.com/",
            """
            <html><head><title>Beta Bank</title>
            <meta property="og:site_name" content="Beta Bank"></head>
            <body><h1>Beta Bank</h1><p>Banking services.</p></body></html>
            """,
        )
        fetch = make_fetch({"https://betabank.com/": home})
        result = cv.verify_company("Acme Corp", "https://betabank.com", fetch_func=fetch)

        self.assertEqual(result["status"], cv.STATUS_UNVERIFIED)
        self.assertTrue(result["conflicts"])
        self.assertIn("Beta Bank", " ".join(result["conflicts"]))

    def test_candidate_domains_are_checked_when_url_is_absent(self):
        home = page(
            "https://acmerobotics.com/",
            """
            <html><head><title>Acme Robotics</title>
            <meta property="og:site_name" content="Acme Robotics"></head>
            <body><h1>Acme Robotics</h1><p>hello@acmerobotics.com</p>
            <a href="/careers">Careers</a></body></html>
            """,
        )
        careers = page(
            "https://acmerobotics.com/careers",
            "<html><head><title>Acme Robotics Careers</title></head><body><p>Engineer roles</p></body></html>",
        )
        fetch = make_fetch({"https://acmerobotics.com/": home, "https://acmerobotics.com/careers": careers})
        result = cv.verify_company("Acme Robotics", None, fetch_func=fetch)

        self.assertGreaterEqual(len(result["candidates"]), 1)
        self.assertEqual(result["candidates"][0]["label"], "Candidate website")
        self.assertEqual(result["domain"], "acmerobotics.com")
        self.assertEqual(result["status"], cv.STATUS_PARTIALLY)
        self.assertIn("candidate", result["status_reason"].lower())
        self.assertTrue(result["source_urls"])

    def test_http_403_uses_careers_domain_fallback_evidence(self):
        home = page(
            "https://careers.caterpillar.com/en/",
            """
            <html><head><title>Caterpillar Careers | Build What Matters</title>
            <meta property="og:site_name" content="Caterpillar"></head>
            <body><h1>Careers at Caterpillar</h1>
            <p>We are hiring a Software Engineer to join our team.</p></body></html>
            """,
        )
        failures = {
            "https://www.caterpillar.com/": cv.FetchError(
                "The website returned HTTP 403.", status_code=403
            ),
        }
        fetch = make_fetch({"https://careers.caterpillar.com/": home}, failures=failures)
        result = cv.verify_company(
            "Caterpillar Inc",
            "https://www.caterpillar.com/",
            job_title="Software Engineer",
            fetch_func=fetch,
        )

        self.assertEqual(result["status"], cv.STATUS_PARTIALLY)
        self.assertNotEqual(result["status"], cv.STATUS_VERIFIED)
        self.assertTrue(result["primary_access_denied"])
        self.assertTrue(result["fallback_used"])
        self.assertIsNone(result["official_website"])
        self.assertFalse(result.get("official_website_confirmed"))
        self.assertEqual(result["domain"], "careers.caterpillar.com")
        self.assertEqual(result["careers_page"], "https://careers.caterpillar.com/en/")
        self.assertEqual(result["job_check"]["result"], "terms_only")
        self.assertIn("not independently confirmed", result["job_check"]["detail"].lower())
        self.assertIn("403", result["status_reason"])
        self.assertIn("access denied", result["status_reason"].lower())
        self.assertIn("not that the company is fake", result["status_reason"].lower())
        self.assertTrue(any(check["label"] == "Submitted website access" for check in result["checks"]))
        self.assertTrue(any("HTTP 403" in check["detail"] for check in result["checks"]))
        self.assertTrue(any("fallback" in (source.get("label") or "").lower() for source in result["sources"]))
        self.assertTrue(any("submitted website" in (source.get("label") or "").lower() and "not accessible" in (source.get("label") or "").lower() for source in result["sources"]))
        self.assertTrue(any("not confirmed" in (result.get("status_reason") or "").lower() for _ in [0]))

    def test_http_403_without_fallback_evidence_stays_unable(self):
        failures = {
            "https://www.caterpillar.com/": cv.FetchError(
                "The website returned HTTP 403.", status_code=403
            ),
            "https://careers.caterpillar.com/": cv.FetchError(
                "The website returned HTTP 403.", status_code=403
            ),
            "https://jobs.caterpillar.com/": cv.FetchError("Could not resolve the website host."),
            "https://caterpillar.com/careers": cv.FetchError(
                "The website returned HTTP 403.", status_code=403
            ),
        }
        fetch = make_fetch({}, failures=failures)
        result = cv.verify_company(
            "Caterpillar Inc",
            "https://www.caterpillar.com/",
            job_title="Software Engineer",
            fetch_func=fetch,
        )

        self.assertEqual(result["status"], cv.STATUS_UNABLE)
        self.assertTrue(result["primary_access_denied"])
        self.assertTrue(result["fallback_attempted"])
        self.assertFalse(result["fallback_used"])
        self.assertIsNone(result["official_website"])
        self.assertIn("403", result["status_reason"])
        self.assertIn("access denied", result["status_reason"].lower())
        self.assertIn("not that the company is fake", result["status_reason"].lower())
        self.assertEqual(result["job_check"]["result"], "cannot_confirm")
        labels = " ".join(s.get("label", "") for s in result.get("sources", []))
        self.assertIn("HTTP 403", labels)
        self.assertIn("DNS", labels)

    def test_http_403_investor_faq_fallback_not_labeled_as_careers(self):
        investor_faq = page(
            "https://www.tcs.com/investors/faqs",
            """
            <html><head><title>Investor FAQs - Tata Consultancy Services</title>
            <meta property="og:site_name" content="Tata Consultancy Services"></head>
            <body><h1>Tata Consultancy Services Investor FAQs</h1>
            <p>Registered Office: TCS House, Raveline Street, Fort, Mumbai 400001, India.</p>
            <p>Contact: investor.relations@tcs.com</p></body></html>
            """,
        )
        failures = {
            "https://www.tcs.com/": cv.FetchError("The website returned HTTP 403.", status_code=403),
            "https://careers.tcs.com/": cv.FetchError("Could not resolve the website host."),
            "https://jobs.tcs.com/": cv.FetchError("Could not resolve the website host."),
            "https://tcs.com/careers": cv.FetchError("The website returned HTTP 403.", status_code=403),
        }
        fetch = make_fetch({"https://www.tcs.com/investors/faqs": investor_faq}, failures=failures)
        result = cv.verify_company(
            "Tata Consultancy Services",
            "https://www.tcs.com/",
            job_title="Software Engineer",
            fetch_func=fetch,
        )

        self.assertNotEqual(result["status"], cv.STATUS_VERIFIED)
        self.assertTrue(result["primary_access_denied"])
        self.assertTrue(result["fallback_used"])
        self.assertFalse(result.get("official_website_confirmed"))
        self.assertIsNone(result.get("official_website"))
        # Investor FAQ URL must never be labeled as careers
        for source in result.get("sources", []):
            label = (source.get("label") or "").lower()
            url = (source.get("url") or "").lower()
            if "/investor" in url:
                self.assertNotIn("career", label, source)
                self.assertIn("investor", label, source)
        investor_sources = [s for s in result.get("sources", []) if "/investor" in (s.get("url") or "").lower()]
        self.assertTrue(investor_sources)
        self.assertTrue(any("investor" in (s.get("label") or "").lower() for s in investor_sources))
        # careers page should not be set to the investor URL
        self.assertNotEqual((result.get("careers_page") or "").lower(), "https://www.tcs.com/investors/faqs")
        # No careers label on the investor source
        self.assertFalse(any("career" in (s.get("label") or "").lower() and "/investor" in (s.get("url") or "").lower() for s in result.get("sources", [])))

    def test_http_403_careers_fallback_still_labeled_as_careers(self):
        careers = page(
            "https://careers.acme.com/",
            """
            <html><head><title>Careers at Acme Corp</title>
            <meta property="og:site_name" content="Acme Corp"></head>
            <body><h1>Acme Corp Careers</h1><p>Open roles</p></body></html>
            """,
        )
        failures = {"https://www.acme.com/": cv.FetchError("The website returned HTTP 403.", status_code=403)}
        fetch = make_fetch({"https://careers.acme.com/": careers}, failures=failures)
        result = cv.verify_company("Acme Corp", "https://www.acme.com/", fetch_func=fetch)

        self.assertTrue(result["fallback_used"])
        careers_sources = [s for s in result.get("sources", []) if "careers.acme.com" in (s.get("url") or "")]
        self.assertTrue(careers_sources)
        self.assertTrue(any("careers" in (s.get("label") or "").lower() for s in careers_sources))
        self.assertFalse(any("investor" in (s.get("label") or "").lower() for s in careers_sources))

    def test_http_403_independent_address_discovery_uses_trusted_pages_only(self):
        # Main site blocked; only trusted same-domain contact/investor pages are accessible.
        contact = page(
            "https://www.tcs.com/contact",
            """
            <html><head><title>Contact - Tata Consultancy Services</title>
            <meta property="og:site_name" content="Tata Consultancy Services"></head>
            <body><h1>Contact Tata Consultancy Services</h1>
            <p>Registered Office: TCS House, Raveline Street, Fort, Mumbai 400001, India.</p>
            <p>Corporate Office: TCS Banyan Park, Mumbai 400093, India.</p></body></html>
            """,
        )
        failures = {
            "https://www.tcs.com/": cv.FetchError("The website returned HTTP 403.", status_code=403),
            "https://careers.tcs.com/": cv.FetchError("Could not resolve the website host."),
            "https://jobs.tcs.com/": cv.FetchError("Could not resolve the website host."),
            "https://tcs.com/careers": cv.FetchError("The website returned HTTP 403.", status_code=403),
            "https://www.tcs.com/investors": cv.FetchError("The website returned HTTP 403.", status_code=403),
            "https://www.tcs.com/investor-relations": cv.FetchError("The website returned HTTP 403.", status_code=403),
            "https://www.tcs.com/investors/faqs": cv.FetchError("The website returned HTTP 403.", status_code=403),
            "https://www.tcs.com/investors/faq": cv.FetchError("The website returned HTTP 403.", status_code=403),
            "https://www.tcs.com/contact-us": cv.FetchError("The website returned HTTP 403.", status_code=403),
            "https://www.tcs.com/about": cv.FetchError("The website returned HTTP 403.", status_code=403),
            "https://www.tcs.com/about-us": cv.FetchError("The website returned HTTP 403.", status_code=403),
            "https://tcs.com/investors": cv.FetchError("The website returned HTTP 403.", status_code=403),
            "https://tcs.com/contact": cv.FetchError("The website returned HTTP 403.", status_code=403),
        }
        fetch = make_fetch({"https://www.tcs.com/contact": contact}, failures=failures)
        result = cv.verify_company("Tata Consultancy Services", "https://www.tcs.com/", fetch_func=fetch)

        # Must not be upgraded to Verified by address discovery.
        self.assertEqual(result["status"], cv.STATUS_UNABLE)
        self.assertTrue(result["primary_access_denied"])
        self.assertIsNone(result.get("official_website"))
        self.assertFalse(result.get("official_website_confirmed"))

        # Address evidence is captured with exact source URL and office type.
        addresses = (result.get("contact_details") or {}).get("addresses") or []
        self.assertTrue(addresses)
        office_types = {(a.get("office_type") or "") for a in addresses}
        self.assertIn("Registered Office", office_types)
        self.assertIn("Corporate Office", office_types)
        for a in addresses:
            self.assertIn("https://www.tcs.com/contact", a.get("sources") or [])
            self.assertIn("tcs", (a.get("value") or "").lower())

        # Location reference is evidence-backed only and uses safe Google Maps URL.
        loc = cv.build_location_reference(result)
        self.assertTrue(loc.get("available"))
        self.assertIn("https://www.tcs.com/contact", (loc.get("source") or ""))
        self.assertTrue((loc.get("maps_url") or "").startswith("https://www.google.com/maps/search/?api=1&query="))
        self.assertEqual(len(loc.get("locations") or []), 2)
        self.assertTrue(all(l.get("source") == "https://www.tcs.com/contact" for l in (loc.get("locations") or [])))
        self.assertTrue(all(l.get("maps_url") for l in (loc.get("locations") or [])))
        self.assertTrue(all(l.get("evidence_backed") is True for l in (loc.get("locations") or [])))

        # No invented/unsafe source and no status upgrade.
        self.assertFalse(any((s.get("url") or "").startswith("javascript:") for s in (result.get("sources") or [])))
        self.assertNotEqual(result.get("status"), cv.STATUS_VERIFIED)

    def test_careers_fallback_urls_and_host_detection(self):
        urls = cv._careers_fallback_urls("https://www.caterpillar.com/")
        self.assertEqual(urls[0], "https://careers.caterpillar.com/")
        self.assertIn("https://jobs.caterpillar.com/", urls)
        self.assertIn("https://caterpillar.com/careers", urls)
        self.assertTrue(cv._looks_like_careers("https://careers.caterpillar.com/"))
        self.assertTrue(cv._looks_like_careers("https://www.caterpillar.com/en/careers.html"))

    def test_domain_helpers(self):
        self.assertEqual(cv.company_core_tokens("Acme Corp Pvt Ltd"), ["acme"])
        self.assertEqual(cv.company_core_tokens("The Acme Corporation"), ["acme"])
        self.assertEqual(cv.registrable_domain("www.acme.co.uk"), "acme.co.uk")
        self.assertTrue(cv._domain_matches_name("acme.com", "Acme Corp"))
        self.assertFalse(cv._domain_matches_name("betabank.com", "Acme Corp"))

    def test_careers_links_prefer_same_site_and_allow_known_ats(self):
        links = [
            {"href": "https://jobs.lever.co/acme", "text": "Open roles"},
            {"href": "/careers", "text": "Careers"},
            {"href": "https://unrelated.example/jobs", "text": "Jobs"},
        ]
        result = cv.find_careers_links(links, "https://acme.com")
        self.assertEqual(result[0], "https://acme.com/careers")
        self.assertIn("https://jobs.lever.co/acme", result)
        self.assertNotIn("https://unrelated.example/jobs", result)

    def test_placeholder_phone_is_filtered_and_contact_sources_are_preserved(self):
        self.assertTrue(cv._is_placeholder_phone("+1 (214) 555-1111"))
        self.assertFalse(cv._is_placeholder_phone("+1 (309) 675-1000"))

        home = page(
            "https://acme.com/contact",
            """
            <html><head><title>Contact Acme Corp</title></head><body>
            <p>Call +1 (214) 555-1111 or +1 (309) 675-1000.</p>
            <p>Email info@acme.com</p>
            </body></html>
            """,
        )
        info = cv.parse_page(home["html"], home["url"])

        self.assertNotIn("+1 (214) 555-1111", info["phones"])
        self.assertTrue(any("675" in phone for phone in info["phones"]))
        phone_detail = info["contact_details"]["phones"][0]
        self.assertEqual(phone_detail["verification"], "unverified")
        self.assertEqual(phone_detail["sources"], ["https://acme.com/contact"])
        email_detail = info["contact_details"]["emails"][0]
        self.assertEqual(email_detail["sources"], ["https://acme.com/contact"])

    def test_exact_job_listing_match_uses_accessible_listing_url(self):
        home = page(
            "https://acme.com/",
            """
            <html><head><title>Acme Corp</title>
            <meta property="og:site_name" content="Acme Corp"></head>
            <body><h1>Acme Corp</h1><p>Welcome.</p>
            <a href="/careers">Careers</a></body></html>
            """,
        )
        careers = page(
            "https://acme.com/careers",
            """
            <html><head><title>Careers at Acme Corp</title></head><body>
            <h1>Open roles</h1><p>Software Engineer openings</p>
            <a href="/jobs/123">Software Engineer</a>
            </body></html>
            """,
        )
        listing = page(
            "https://acme.com/jobs/123",
            """
            <html><head><title>Software Engineer | Acme Corp</title></head>
            <body><h1>Software Engineer</h1><p>Apply now.</p></body></html>
            """,
        )
        fetch = make_fetch({
            "https://acme.com/": home,
            "https://acme.com/careers": careers,
            "https://acme.com/jobs/123": listing,
        })
        result = cv.verify_company(
            "Acme Corp", "https://acme.com", "Software Engineer", fetch_func=fetch
        )

        job = result["job_check"]
        self.assertEqual(job["result"], "exact_listing_match")
        self.assertEqual(job["source"], "https://acme.com/jobs/123")
        self.assertEqual(job["listing_url"], "https://acme.com/jobs/123")
        self.assertIn("exact title", job["detail"].lower())
        self.assertTrue(any(
            source["url"] == "https://acme.com/jobs/123"
            and "job listing" in source["label"].lower()
            for source in result["sources"]
        ))

    def test_job_terms_without_individual_listing_are_not_confirmed(self):
        home = page(
            "https://acme.com/",
            """
            <html><head><title>Acme Corp</title>
            <meta property="og:site_name" content="Acme Corp"></head>
            <body><h1>Acme Corp</h1><a href="/careers">Careers</a></body></html>
            """,
        )
        careers = page(
            "https://acme.com/careers",
            """
            <html><head><title>Careers at Acme Corp</title></head>
            <body><h1>Open roles</h1><p>Software Engineer openings.</p></body></html>
            """,
        )
        fetch = make_fetch({
            "https://acme.com/": home,
            "https://acme.com/careers": careers,
        })
        result = cv.verify_company(
            "Acme Corp", "https://acme.com", "Software Engineer", fetch_func=fetch
        )

        job = result["job_check"]
        self.assertEqual(job["result"], "terms_only")
        self.assertIn("not independently confirmed", job["detail"].lower())
        self.assertIsNone(job.get("listing_url"))

    def test_inaccessible_job_listing_is_not_confirmed(self):
        home = page(
            "https://acme.com/",
            """
            <html><head><title>Acme Corp</title>
            <meta property="og:site_name" content="Acme Corp"></head>
            <body><h1>Acme Corp</h1><a href="/careers">Careers</a></body></html>
            """,
        )
        careers = page(
            "https://acme.com/careers",
            """
            <html><head><title>Careers at Acme Corp</title></head><body>
            <p>Software Engineer openings</p>
            <a href="/jobs/999">Software Engineer</a>
            </body></html>
            """,
        )
        failures = {
            "https://acme.com/jobs/999": cv.FetchError("The listing could not be reached."),
        }
        fetch = make_fetch({
            "https://acme.com/": home,
            "https://acme.com/careers": careers,
        }, failures=failures)
        result = cv.verify_company(
            "Acme Corp", "https://acme.com", "Software Engineer", fetch_func=fetch
        )

        job = result["job_check"]
        self.assertEqual(job["result"], "cannot_confirm")
        self.assertIn("could be accessed", job["detail"].lower())
        self.assertIn("not independently confirmed", job["detail"].lower())


if __name__ == "__main__":
    unittest.main()
