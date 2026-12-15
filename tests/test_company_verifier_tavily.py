import os
import unittest
from unittest.mock import patch

import company_verifier as cv


class TavilyFallbackTests(unittest.TestCase):
    def setUp(self):
        self._old_env = {k: os.environ.get(k) for k in (
            "COMPANY_VERIFY_SEARCH_PROVIDER",
            "COMPANY_VERIFY_SEARCH_ENDPOINT",
            "COMPANY_VERIFY_SEARCH_API_KEY",
            "GEMINI_API_KEY",
            "GEMINI_MODEL",
            "GEMINI_GROUNDING_MODEL",
            "TAVILY_API_KEY",
        )}
        for k in self._old_env:
            os.environ.pop(k, None)

    def tearDown(self):
        for k, v in self._old_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def _fake_tavily_response(self, status_code=200, payload=None, json_exc=None):
        class Resp:
            pass
        r = Resp()
        r.status_code = status_code
        if json_exc is not None:
            r.json = lambda: (_ for _ in ()).throw(json_exc)
        else:
            r.json = lambda: payload
        return r

    def test_tavily_success_normalizes_results_as_third_party_references(self):
        os.environ["COMPANY_VERIFY_SEARCH_PROVIDER"] = "tavily"
        os.environ["TAVILY_API_KEY"] = "tvly-test-secret"

        calls = {}

        def fake_post(url, json=None, headers=None, timeout=None, allow_redirects=None):
            calls["url"] = url
            calls["json"] = json
            calls["headers"] = headers
            calls["timeout"] = timeout
            calls["allow_redirects"] = allow_redirects
            return self._fake_tavily_response(200, {
                "results": [
                    {"title": "Acme Corp - Official Site", "url": "https://acme.example/", "content": "Acme Corp headquarters in Dublin."},
                    {"title": "Acme Careers", "url": "https://acme.example/careers", "content": "Jobs at Acme Corp."},
                ]
            })

        with patch.object(cv.requests, "post", side_effect=fake_post) as post_mock:
            result = cv._lookup_independent_evidence("Acme Corp", "https://acme.example")

        post_mock.assert_called_once()
        self.assertEqual(calls["url"], "https://api.tavily.com/search")
        self.assertEqual(calls["allow_redirects"], False)
        self.assertEqual(calls["headers"].get("Authorization"), "Bearer tvly-test-secret")
        self.assertEqual(calls["json"].get("search_depth"), "basic")
        self.assertLessEqual(calls["json"].get("max_results"), 5)
        self.assertIn("Acme Corp", calls["json"].get("query", ""))
        self.assertFalse(calls["json"].get("include_raw_content"))
        self.assertEqual(result.get("provider"), "tavily")
        self.assertEqual(result.get("status"), "found")
        self.assertEqual(len(result.get("matches") or []), 2)
        for m in result["matches"]:
            self.assertEqual(m.get("evidence_category"), "third_party_reference")
            self.assertEqual(m.get("confidence"), "low")
            self.assertIn("unverified", (m.get("note") or "").lower())
            self.assertNotIn("proof", (m.get("note") or "").lower().replace("not proof", ""))
        self.assertEqual(result["matches"][0].get("url"), "https://acme.example/")
        self.assertIn("Dublin", result["matches"][0].get("snippet") or "")
        # key must not leak
        self.assertNotIn("tvly-test-secret", str(result))

    def test_auto_falls_back_to_tavily_when_gemini_quota_unavailable(self):
        os.environ["COMPANY_VERIFY_SEARCH_PROVIDER"] = "auto"
        os.environ["GEMINI_API_KEY"] = "gemini-secret"
        os.environ["TAVILY_API_KEY"] = "tvly-test-secret"

        gemini_unavailable = {
            "provider": "gemini_grounding",
            "configured": True,
            "status": "unavailable",
            "matches": [],
            "grounding_metadata": {},
            "note": "Google Search Grounding is unavailable because Gemini API quota/billing is not available right now. Independent web references were not used. Existing website checks still apply.",
        }

        def fake_post(url, json=None, headers=None, timeout=None, allow_redirects=None):
            return self._fake_tavily_response(200, {
                "results": [{"title": "Acme", "url": "https://acme.example", "content": "Acme Corp office"}]
            })

        with patch.object(cv, "_gemini_grounding_lookup", return_value=gemini_unavailable) as mock_gemini, \
             patch.object(cv.requests, "post", side_effect=fake_post) as post_mock:
            result = cv._lookup_independent_evidence("Acme Corp", "https://acme.example")

        mock_gemini.assert_called_once()
        post_mock.assert_called_once()
        self.assertEqual(result.get("provider"), "tavily")
        self.assertEqual(result.get("fallback_from"), "gemini_grounding")
        self.assertEqual(result.get("status"), "found")
        self.assertTrue(result.get("matches"))
        self.assertNotIn("gemini-secret", str(result))
        self.assertNotIn("tvly-test-secret", str(result))

    def test_tavily_quota_429_is_handled_gracefully(self):
        os.environ["COMPANY_VERIFY_SEARCH_PROVIDER"] = "tavily"
        os.environ["TAVILY_API_KEY"] = "tvly-test-secret"

        with patch.object(cv.requests, "post", return_value=self._fake_tavily_response(429, {"error": "rate limit"})):
            result = cv._lookup_independent_evidence("Acme Corp")

        self.assertEqual(result.get("status"), "unavailable")
        self.assertEqual(result.get("matches"), [])
        self.assertIn("quota/rate", (result.get("note") or "").lower())
        self.assertNotIn("tvly-test-secret", str(result))

    def test_tavily_auth_errors_handled_gracefully(self):
        os.environ["COMPANY_VERIFY_SEARCH_PROVIDER"] = "tavily"
        os.environ["TAVILY_API_KEY"] = "tvly-test-secret"

        for code in (401, 403):
            with patch.object(cv.requests, "post", return_value=self._fake_tavily_response(code, {"error": "bad"})):
                result = cv._lookup_independent_evidence("Acme Corp")
            self.assertEqual(result.get("status"), "unavailable")
            self.assertEqual(result.get("matches"), [])
            self.assertNotIn("tvly-test-secret", str(result))

    def test_tavily_malformed_json_and_empty_results(self):
        os.environ["COMPANY_VERIFY_SEARCH_PROVIDER"] = "tavily"
        os.environ["TAVILY_API_KEY"] = "tvly-test-secret"

        with patch.object(cv.requests, "post", return_value=self._fake_tavily_response(200, json_exc=ValueError("bad json"))):
            result = cv._lookup_independent_evidence("Acme Corp")
        self.assertEqual(result.get("status"), "unavailable")
        self.assertEqual(result.get("matches"), [])

        with patch.object(cv.requests, "post", return_value=self._fake_tavily_response(200, {"results": []})):
            result = cv._lookup_independent_evidence("Acme Corp")
        self.assertEqual(result.get("status"), "unavailable")
        self.assertEqual(result.get("matches"), [])

        with patch.object(cv.requests, "post", return_value=self._fake_tavily_response(200, {"oops": True})):
            result = cv._lookup_independent_evidence("Acme Corp")
        self.assertEqual(result.get("status"), "unavailable")

    def test_tavily_network_failure_handled(self):
        os.environ["COMPANY_VERIFY_SEARCH_PROVIDER"] = "tavily"
        os.environ["TAVILY_API_KEY"] = "tvly-test-secret"

        with patch.object(cv.requests, "post", side_effect=cv.requests.RequestException("boom")):
            result = cv._lookup_independent_evidence("Acme Corp")

        self.assertEqual(result.get("status"), "unavailable")
        self.assertEqual(result.get("matches"), [])

    def test_tavily_filters_unsafe_result_urls(self):
        os.environ["COMPANY_VERIFY_SEARCH_PROVIDER"] = "tavily"
        os.environ["TAVILY_API_KEY"] = "tvly-test-secret"

        payload = {
            "results": [
                {"title": "bad", "url": "http://127.0.0.1/admin", "content": "local"},
                {"title": "bad2", "url": "http://169.254.169.254/latest/meta-data", "content": "meta"},
                {"title": "ok", "url": "https://acme.example/about", "content": "Acme Corp"},
            ]
        }
        with patch.object(cv.requests, "post", return_value=self._fake_tavily_response(200, payload)):
            result = cv._lookup_independent_evidence("Acme Corp")

        urls = [m.get("url") for m in (result.get("matches") or [])]
        self.assertNotIn("http://127.0.0.1/admin", urls)
        self.assertNotIn("http://169.254.169.254/latest/meta-data", urls)
        self.assertIn("https://acme.example/about", urls)

    def test_tavily_not_configured_without_key(self):
        os.environ["COMPANY_VERIFY_SEARCH_PROVIDER"] = "tavily"
        os.environ.pop("TAVILY_API_KEY", None)

        with patch.object(cv.requests, "post") as post_mock:
            result = cv._lookup_independent_evidence("Acme Corp")

        post_mock.assert_not_called()
        self.assertEqual(result.get("status"), "not_configured")
        self.assertEqual(result.get("matches"), [])


if __name__ == "__main__":
    unittest.main()
