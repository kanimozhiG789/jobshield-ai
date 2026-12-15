
import unittest
from unittest.mock import patch

from company_verifier_recovered import (
    FetchError,
    UnsafeURLError,
    validate_public_url,
    verify_company,
    normalize_url,
    _domain_identity,
    build_google_maps_search_url,
    build_location_reference,
)


def _no_dns_validation(url):
    return url



class CompanyVerificationTests(unittest.TestCase):
    def test_ssrf_private_ip_blocked(self):
        for url in [
            "http://127.0.0.1/",
            "http://10.0.0.5/",
            "http://192.168.1.2/",
            "http://169.254.169.254/",
            "http://localhost/",
        ]:
            with self.assertRaises(UnsafeURLError):
                validate_public_url(url)

    @patch("company_verifier_recovered.validate_public_url", side_effect=_no_dns_validation)
    def test_http_403_preserves_domain_and_is_unable_not_unverified(self, _mock_v):
        def fake_403(url, timeout=None):
            raise FetchError("The website denied access (HTTP 403).", status_code=403)

        r = verify_company("Infosys", "https://www.infosys.com/careers", job_title="Software Engineer", fetch_func=fake_403)
        self.assertEqual(r["status"], "Unable to Verify")
        self.assertIsNone(r["official_website"])
        self.assertFalse(r.get("official_website_confirmed"))
        self.assertEqual((r.get("website_identity") or {}).get("recognized_domain"), "www.infosys.com")
        self.assertEqual((r.get("website_identity") or {}).get("access_status"), "access_denied")
        # domain identity separated
        self.assertEqual((r.get("domain_identity") or {}).get("name_alignment"), "aligned")
        # technical failure present
        tech = r.get("technical_checks") or []
        self.assertTrue(any(c.get("result") == "access_denied" for c in tech))
        # no negative "not_found" identity content claims
        unavailable = r.get("unavailable_checks") or []
        self.assertTrue(any(c.get("label") == "Company identity evidence" and c.get("result") == "unavailable" for c in unavailable))
        # reason explains 403 is not fake proof
        self.assertIn("HTTP 403", r.get("status_reason", ""))
        self.assertIn("not proof", r.get("status_reason", "").lower())

    @patch("company_verifier_recovered.validate_public_url", side_effect=_no_dns_validation)
    def test_dns_failure_unable_to_verify(self, _mock_v):
        def fake_dns(url, timeout=None):
            raise FetchError("Could not resolve the website host.")

        r = verify_company("Example Corp", "https://example.invalid", fetch_func=fake_dns)
        self.assertEqual(r["status"], "Unable to Verify")
        self.assertTrue(any(c.get("result") == "error" or c.get("result") == "dns_failure" for c in (r.get("technical_checks") or r.get("checks") or [])))
        self.assertEqual((r.get("website_identity") or {}).get("recognized_domain"), "example.invalid")

    @patch("company_verifier_recovered.validate_public_url", side_effect=_no_dns_validation)
    def test_timeout_unable_to_verify(self, _mock_v):
        def fake_timeout(url, timeout=None):
            raise FetchError("The website could not be reached (timeout).")

        r = verify_company("Example Corp", "https://example.com", fetch_func=fake_timeout)
        self.assertEqual(r["status"], "Unable to Verify")
        self.assertIn("technical", r.get("status_reason", "").lower() + " " .join(r.get("limitations") or []).lower())

    def test_domain_name_alignment_is_signal_only(self):
        di = _domain_identity("Infosys", "https://www.infosys.com")
        self.assertEqual(di["name_alignment"], "aligned")
        self.assertIn("not proof", di["detail"].lower())
        di2 = _domain_identity("Infosys", "https://totallydifferent.com")
        self.assertEqual(di2["name_alignment"], "not_aligned")

    @patch("company_verifier_recovered.validate_public_url", side_effect=_no_dns_validation)
    def test_accessible_website_with_matching_evidence(self, _mock_v):
        home = b"""<html><head><title>Acme Corp - Official Site</title><meta property='og:site_name' content='Acme Corp'>
        <script type="application/ld+json">{"@type":"Organization","name":"Acme Corp","address":{"streetAddress":"1 Main St","addressLocality":"Dublin","addressCountry":"IE"}}</script>
        </head><body><h1>Acme Corp</h1><p>Welcome to Acme Corp.</p><a href='/careers'>Careers</a><p>Contact: info@acme.example/contact</p></body></html>"""
        careers = b"""<html><head><title>Careers at Acme Corp</title></head><body><h1>Careers</h1><a href='/jobs/123'>Software Engineer</a></body></html>"""
        job = b"""<html><head><title>Software Engineer</title></head><body><h1>Software Engineer</h1><p>Job at Acme Corp</p></body></html>"""
        def fake_fetch(url, timeout=None):
            if url.endswith('/careers'):
                return {'url':url,'status_code':200,'html':careers,'truncated':False}
            if '/jobs/123' in url:
                return {'url':url,'status_code':200,'html':job,'truncated':False}
            return {'url':url,'status_code':200,'html':home,'truncated':False}

        r = verify_company("Acme Corp", "https://acme.example", job_title="Software Engineer", fetch_func=fake_fetch)
        self.assertIn(r["status"], ("Verified", "Partially Verified"))
        # domain recognized
        self.assertEqual((r.get("website_identity") or {}).get("recognized_domain"), "acme.example")
        # exact title matched
        self.assertEqual((r.get("job_check") or {}).get("result"), "exact_listing_match")
        self.assertIn("not prove", (r.get("job_check") or {}).get("detail","").lower())

    @patch("company_verifier_recovered.validate_public_url", side_effect=_no_dns_validation)
    def test_missing_evidence_is_unavailable_not_negative(self, _mock_v):
        def fake_403(url, timeout=None):
            raise FetchError("The website denied access (HTTP 403).", status_code=403)
        r = verify_company("Infosys", "https://www.infosys.com", fetch_func=fake_403)
        # content-dependent checks should be unavailable
        labels = {c["label"]: c["result"] for c in r.get("checks", [])}
        self.assertEqual(labels.get("Company identity evidence"), "unavailable")
        self.assertEqual(labels.get("Careers page"), "unavailable")
        self.assertEqual(labels.get("Public contact information"), "unavailable")
        self.assertEqual(labels.get("Company address"), "unavailable")

    @patch("company_verifier_recovered.validate_public_url", side_effect=_no_dns_validation)
    def test_conflicting_evidence_unverified(self, _mock_v):
        html = b"""<html><head><title>Beta Widgets Ltd - Official</title><meta property='og:site_name' content='Beta Widgets Ltd'></head>
        <body><h1>Beta Widgets Ltd</h1><p>We are Beta Widgets Ltd.</p></body></html>"""
        def fake_fetch(url, timeout=None):
            return {'url':url,'status_code':200,'html':html,'truncated':False}
        r = verify_company("Acme Corp", "https://betawidgets.example", fetch_func=fake_fetch)
        self.assertEqual(r["status"], "Unverified")
        self.assertTrue(r.get("conflicts") or any(c.get("result") == "conflict" for c in r.get("checks",[])))

    @patch("company_verifier_recovered.validate_public_url", side_effect=_no_dns_validation)
    def test_job_title_exact_matching_only(self, _mock_v):
        home = b"""<html><head><title>Acme Corp</title></head><body><h1>Acme Corp</h1><a href='/careers'>Careers</a></body></html>"""
        careers = b"""<html><head><title>Careers</title></head><body><h1>Careers</h1><a href='/jobs/1'>Senior Software Engineer</a></body></html>"""
        job = b"""<html><head><title>Senior Software Engineer</title></head><body><h1>Senior Software Engineer</h1></body></html>"""
        def fake_fetch(url, timeout=None):
            if url.endswith('/careers'): return {'url':url,'status_code':200,'html':careers,'truncated':False}
            if url.endswith('/jobs/1'): return {'url':url,'status_code':200,'html':job,'truncated':False}
            return {'url':url,'status_code':200,'html':home,'truncated':False}
        r = verify_company("Acme Corp", "https://acme.example", job_title="Software Engineer", fetch_func=fake_fetch)
        # exact title "Software Engineer" should NOT match "Senior Software Engineer"
        self.assertNotEqual((r.get("job_check") or {}).get("result"), "exact_listing_match")

    @patch("company_verifier_recovered.validate_public_url", side_effect=_no_dns_validation)
    def test_403_with_fallback_accessible_gives_partial_not_unverified(self, _mock_v):
        # submitted 403, fallback careers page accessible and supports name
        def fake_fetch(url, timeout=None):
            if 'www.infosys.com' in url:
                raise FetchError("The website denied access (HTTP 403).", status_code=403)
            # fallback
            html = b"""<html><head><title>Infosys Careers</title></head><body><h1>Infosys Careers</h1><p>Infosys careers portal</p></body></html>"""
            return {'url':url,'status_code':200,'html':html,'truncated':False}
        r = verify_company("Infosys", "https://www.infosys.com", fetch_func=fake_fetch)
        self.assertIn(r["status"], ("Partially Verified", "Unable to Verify"))
        self.assertNotEqual(r["status"], "Unverified")
        self.assertTrue(r.get("primary_access_denied"))

    @patch("company_verifier_recovered.validate_public_url", side_effect=_no_dns_validation)
    def test_backward_compat_result_keys(self, _mock_v):
        def fake_dns(url, timeout=None):
            raise FetchError("Could not resolve the website host.")
        r = verify_company("Example", "https://example.invalid", fetch_func=fake_dns)
        for key in ["company_name","submitted_url","status","status_reason","checked_at","official_website","domain","careers_page","contact_info","checks","matching","conflicts","sources","source_urls","evidence_summary"]:
            self.assertIn(key, r)

    def test_location_reference_requires_evidence_and_builds_safe_maps_url(self):
        res = {
            'contact_details': {'addresses':[{'value':'1 Main St, Dublin, IE','sources':['https://acme.example/contact'],'origin':'structured data postalAddress','verification':'unverified'}]},
            'contact_info': {'addresses':['1 Main St, Dublin, IE']},
            'checks':[{'label':'Company address','result':'found','source':'https://acme.example/contact'}]
        }
        loc = build_location_reference(res)
        self.assertTrue(loc['available'])
        self.assertEqual(loc['address'], '1 Main St, Dublin, IE')
        self.assertTrue(loc['maps_url'].startswith('https://www.google.com/maps/search/?api=1&query='))
        self.assertIn('1+Main+St', loc['maps_url'])
        self.assertEqual(loc['source'], 'https://acme.example/contact')

    def test_location_missing_or_unverified_is_not_shown(self):
        loc = build_location_reference({'contact_details':{'addresses':[]},'contact_info':{'addresses':[]},'checks':[]})
        self.assertFalse(loc['available'])
        self.assertIsNone(loc['maps_url'])
        self.assertIn('could not be confirmed', (loc.get('status_detail') or '').lower())
        # legacy string without evidence-backed check/source must not be shown
        loc2 = build_location_reference({'contact_details':{'addresses':[]},'contact_info':{'addresses':['Somewhere 123']},'checks':[{'label':'Company address','result':'not_found','source':'https://x.test'}]})
        self.assertFalse(loc2['available'])

    def test_location_special_chars_encoded_and_url_validated(self):
        url = build_google_maps_search_url('M?nchen & Co, #5 / A-Block')
        self.assertIsNotNone(url)
        self.assertTrue(url.startswith('https://www.google.com/maps/search/?api=1&query='))
        self.assertIn('%26', url)
        self.assertIn('%23', url)
        self.assertNotIn(' ', url)

    @patch("company_verifier_recovered.validate_public_url", side_effect=_no_dns_validation)
    def test_timeout_careers_wording_not_implying_search(self, _mock_v):
        def fake_timeout(url, timeout=None):
            raise FetchError("The website could not be reached (timeout).")
        r = verify_company("Infosys", "https://www.infosys.com", fetch_func=fake_timeout)
        careers = next(c for c in r.get("checks", []) if c.get("label") == "Careers page")
        self.assertEqual(careers.get("result"), "unavailable")
        self.assertIn("could not check whether an official careers page exists", careers.get("detail", "").lower())
        self.assertNotIn("not found", careers.get("detail", "").lower())

    def test_domain_recognition_wording_not_ownership_confirmation(self):
        from company_verifier_recovered import _domain_identity
        di = _domain_identity("Infosys", "https://www.infosys.com")
        self.assertEqual(di.get("name_alignment"), "aligned")
        # wording check via result
        res = {
            'contact_details': {'addresses':[]},
            'contact_info': {'addresses':[]},
            'checks': []
        }
        # build via verify_company path would need mocks; check constant text directly
        from company_verifier_recovered import _empty_result
        r = _empty_result("Infosys", "https://www.infosys.com", "Unable to Verify", "x", "2026-01-01T00:00:00+00:00", domain_identity=di, technical_issue={"kind":"access_denied","detail":"HTTP 403"})
        dom = next(c for c in r.get("checks", []) if c.get("label") == "Domain recognition")
        self.assertIn("submitted domain identified", dom.get("detail", "").lower())
        self.assertIn("does not independently confirm company ownership", dom.get("detail", "").lower())

    def test_utc_naive_timestamp_displayed_as_ist_consistently(self):
        from company_verifier_recovered import _display_time
        from datetime import datetime, timezone
        naive_utc = datetime(2026, 12, 12, 16, 24, 0)  # stored as naive UTC
        aware_utc = datetime(2026, 12, 12, 16, 24, 0, tzinfo=timezone.utc)
        self.assertEqual(_display_time(naive_utc), "2026-12-12 21:54 IST")
        self.assertEqual(_display_time(aware_utc), "2026-12-12 21:54 IST")

    @patch("company_verifier_recovered.validate_public_url", side_effect=_no_dns_validation)
    def test_infosys_403_uses_same_domain_official_faq_for_registered_office(self, _mock_v):
        faq_html = b'''<html><head><title>Infosys - FAQs | Investors</title></head><body>
        <h1>Investor FAQs</h1>
        <p>Registered Office: Infosys Limited, Electronics City, Hosur Road, Bengaluru, Karnataka 560 100, India.</p>
        <p>Corporate Headquarters: Infosys Limited, 44, Infosys Avenue, Electronics City, Hosur Road, Bengaluru 560 100, Karnataka, India.</p>
        </body></html>'''
        def fake(url, timeout=None):
            u=(url or '').lower()
            if 'infosys.com' in u and ('faq' in u or 'investor' in u):
                return {"url": url, "status_code": 200, "headers": {"content-type":"text/html"}, "html": faq_html, "truncated": False}
            if 'infosys.com' in u:
                e = FetchError("Access denied by the website (HTTP 403)."); e.status_code = 403; raise e
            raise FetchError("The website could not be reached (timeout).")
        r = verify_company("Infosys", "https://www.infosys.com", job_title="Systems Engineer", fetch_func=fake)
        self.assertIn(r.get("status"), ["Partially Verified", "Verified"])
        self.assertNotEqual(r.get("status"), "Unverified")
        loc = build_location_reference(r)
        self.assertTrue(loc.get("available"))
        self.assertGreaterEqual(len(loc.get("locations") or []), 1)
        types = [x.get("office_type","").lower() for x in loc.get("locations") or []]
        self.assertTrue(any("registered office" in t for t in types))
        primary = loc.get("locations")[0]
        self.assertIn("Electronics City", primary.get("address",""))
        self.assertTrue(primary.get("source","").startswith("https://"))
        self.assertTrue(primary.get("maps_url","").startswith("https://www.google.com/maps/search/?api=1&query="))
        self.assertNotIn("No reliable", str(r.get("status_reason","")))

    @patch("company_verifier_recovered.validate_public_url", side_effect=_no_dns_validation)
    def test_no_address_found_hides_map_and_shows_unavailable(self, _mock_v):
        def fake(url, timeout=None):
            return {"url":"https://example.com", "status_code":200, "headers":{"content-type":"text/html"}, "html":b"<html><head><title>Example</title></head><body><h1>Example</h1><p>No address.</p></body></html>", "truncated": False}
        r = verify_company("Example", "https://example.com", fetch_func=fake)
        loc = build_location_reference(r)
        self.assertFalse(loc.get("available"))
        self.assertIsNone(loc.get("maps_url"))
        self.assertEqual(loc.get("locations"), [])

    @patch("company_verifier_recovered.validate_public_url", side_effect=_no_dns_validation)
    def test_dns_failure_unable_to_verify_not_fake(self, _mock_v):
        def fake(url, timeout=None):
            raise FetchError("DNS lookup failed for this website.")
        r = verify_company("Infosys", "https://www.infosys.com", fetch_func=fake)
        self.assertEqual(r.get("status"), "Unable to Verify")
        joined = " ".join([(c.get("detail") or "") for c in (r.get("checks") or [])]).lower()
        self.assertIn("dns", joined)

    def test_google_maps_url_validation_rejects_unsafe(self):
        from company_verifier_recovered import _is_safe_google_maps_url
        self.assertFalse(_is_safe_google_maps_url("http://www.google.com/maps/search/?api=1&query=x"))
        self.assertFalse(_is_safe_google_maps_url("https://evil.com/maps/search/?api=1&query=x"))
        self.assertFalse(_is_safe_google_maps_url("https://www.google.com/maps/place/x"))

    @patch("company_verifier_recovered.validate_public_url", side_effect=_no_dns_validation)
    def test_independent_search_not_configured_no_fake_results(self, _mock_v):
        import os
        oldp = os.environ.get('COMPANY_VERIFY_SEARCH_PROVIDER')
        os.environ['COMPANY_VERIFY_SEARCH_PROVIDER'] = 'none'
        try:
            r = verify_company("Acme", "https://acme.example", fetch_func=lambda url,timeout=None: (_ for _ in ()).throw(FetchError("The website denied access (HTTP 403).", status_code=403)))
        finally:
            if oldp is None: del os.environ['COMPANY_VERIFY_SEARCH_PROVIDER']
            else: os.environ['COMPANY_VERIFY_SEARCH_PROVIDER']=oldp
        ie = r.get('independent_evidence') or {}
        self.assertEqual(ie.get('status'), 'not_configured')
        self.assertEqual(ie.get('matches'), [])

    @patch("company_verifier_recovered.requests.get")
    @patch("company_verifier_recovered.validate_public_url", side_effect=_no_dns_validation)
    def test_independent_search_generic_json_unavailable_on_http_error(self, _mock_v, mock_get):
        import os
        env = {'COMPANY_VERIFY_SEARCH_PROVIDER':'generic_json','COMPANY_VERIFY_SEARCH_ENDPOINT':'https://search.example/api','COMPANY_VERIFY_SEARCH_API_KEY':'test-key'}
        old = {k:os.environ.get(k) for k in env}
        os.environ.update(env)
        class R:
            status_code=503
            content=b''
            def json(self): return {}
        mock_get.return_value = R()
        try:
            r = verify_company("Acme", "https://acme.example", fetch_func=lambda url,timeout=None: (_ for _ in ()).throw(FetchError("The website denied access (HTTP 403).", status_code=403)))
        finally:
            for k,v in old.items():
                if v is None: del os.environ[k]
                else: os.environ[k]=v
        ie = r.get('independent_evidence') or {}
        self.assertEqual(ie.get('status'), 'unavailable')
        self.assertTrue(ie.get('configured'))

    @patch("company_verifier_recovered.requests.get")
    @patch("company_verifier_recovered.validate_public_url", side_effect=_no_dns_validation)
    def test_independent_search_invalid_response(self, _mock_v, mock_get):
        import os
        env = {'COMPANY_VERIFY_SEARCH_PROVIDER':'generic_json','COMPANY_VERIFY_SEARCH_ENDPOINT':'https://search.example/api','COMPANY_VERIFY_SEARCH_API_KEY':'test-key'}
        old = {k:os.environ.get(k) for k in env}
        os.environ.update(env)
        class R:
            status_code=200
            content=b'not json'
            def json(self): raise ValueError('bad json')
        mock_get.return_value = R()
        try:
            r = verify_company("Acme", "https://acme.example", fetch_func=lambda url,timeout=None: (_ for _ in ()).throw(FetchError("The website denied access (HTTP 403).", status_code=403)))
        finally:
            for k,v in old.items():
                if v is None: del os.environ[k]
                else: os.environ[k]=v
        ie = r.get('independent_evidence') or {}
        self.assertEqual(ie.get('status'), 'unavailable')

    @patch("company_verifier_recovered.requests.get")
    @patch("company_verifier_recovered.validate_public_url", side_effect=_no_dns_validation)
    def test_third_party_search_reference_not_treated_as_verified_location(self, _mock_v, mock_get):
        import os
        env = {'COMPANY_VERIFY_SEARCH_PROVIDER':'generic_json','COMPANY_VERIFY_SEARCH_ENDPOINT':'https://search.example/api','COMPANY_VERIFY_SEARCH_API_KEY':'test-key'}
        old = {k:os.environ.get(k) for k in env}
        os.environ.update(env)
        class R:
            status_code=200
            content=b'{"results":[{"title":"Acme office","url":"https://directory.example/acme","snippet":"Acme HQ 1 Main St"}]}'
            def json(self):
                return {"results":[{"title":"Acme office","url":"https://directory.example/acme","snippet":"Acme HQ 1 Main St"}]}
        mock_get.return_value = R()
        def fake(url, timeout=None):
            # no accessible site
            raise FetchError("The website denied access (HTTP 403).", status_code=403)
        try:
            r = verify_company("Acme", "https://acme.example", fetch_func=fake)
        finally:
            for k,v in old.items():
                if v is None: del os.environ[k]
                else: os.environ[k]=v
        ie = r.get('independent_evidence') or {}
        self.assertEqual(ie.get('status'), 'found')
        self.assertEqual(len(ie.get('matches') or []), 1)
        m = ie['matches'][0]
        self.assertEqual(m.get('confidence'), 'low')
        self.assertTrue(any(w in (m.get('note') or '').lower() for w in ['unverified','not proof']))
        # third-party reference must NOT become evidence-backed company location
        loc = build_location_reference(r)
        self.assertFalse(loc.get('available'))

    @patch("company_verifier_recovered.requests.get")
    @patch("company_verifier_recovered.validate_public_url", side_effect=_no_dns_validation)
    def test_conflicting_independent_reference_does_not_auto_verify(self, _mock_v, mock_get):
        import os
        env = {'COMPANY_VERIFY_SEARCH_PROVIDER':'generic_json','COMPANY_VERIFY_SEARCH_ENDPOINT':'https://search.example/api','COMPANY_VERIFY_SEARCH_API_KEY':'test-key'}
        old = {k:os.environ.get(k) for k in env}
        os.environ.update(env)
        class R:
            status_code=200
            content=b'{}'
            def json(self):
                return {"results":[{"title":"Acme official","url":"https://acme-other.example/","snippet":"Acme Corp official site"}]}
        mock_get.return_value = R()
        def fake(url, timeout=None):
            raise FetchError("The website denied access (HTTP 403).", status_code=403)
        try:
            r = verify_company("Acme", "https://acme.example", fetch_func=fake)
        finally:
            for k,v in old.items():
                if v is None: del os.environ[k]
                else: os.environ[k]=v
        self.assertNotEqual(r.get('status'), 'Verified')
        ie = r.get('independent_evidence') or {}
        if ie.get('matches'):
            self.assertNotEqual(ie['matches'][0].get('evidence_category'), 'official_confirmed')


if __name__ == "__main__":
    unittest.main()
