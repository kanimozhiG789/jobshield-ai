import os
import unittest
from unittest.mock import patch

import company_verifier as cv


class SearxngFallbackTests(unittest.TestCase):
    def setUp(self):
        self._old_env = {k: os.environ.get(k) for k in (
            "COMPANY_VERIFY_SEARCH_PROVIDER",
            "COMPANY_VERIFY_SEARCH_ENDPOINT",
            "COMPANY_VERIFY_SEARCH_API_KEY",
            "GEMINI_API_KEY",
            "GEMINI_MODEL",
            "GEMINI_GROUNDING_MODEL",
        )}

    def tearDown(self):
        for k, v in self._old_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def test_searxng_provider_sends_format_json_and_parses_results(self):
        os.environ["COMPANY_VERIFY_SEARCH_PROVIDER"] = "searxng"
        os.environ["COMPANY_VERIFY_SEARCH_ENDPOINT"] = "https://search.example.org/search"
        os.environ.pop("COMPANY_VERIFY_SEARCH_API_KEY", None)

        calls = {}

        class Resp:
            status_code = 200

            def json(self):
                return {
                    "query": "Acme Corp",
                    "results": [
                        {
                            "title": "Acme Corp Annual Report 2025",
                            "url": "https://reports.example.org/acme-annual-report-2025",
                            "content": "Acme Corp registered office details.",
                        }
                    ],
                }

        def fake_get(url, params=None, headers=None, timeout=None):
            calls["url"] = url
            calls["params"] = params
            calls["headers"] = headers
            calls["timeout"] = timeout
            return Resp()

        with patch.object(cv.requests, "get", side_effect=fake_get):
            result = cv._lookup_independent_evidence("Acme Corp", "https://acme.example")

        self.assertEqual(calls["url"], "https://search.example.org/search")
        self.assertEqual(calls["params"].get("q"), "Acme Corp")
        self.assertEqual(calls["params"].get("company"), "Acme Corp")
        self.assertEqual(calls["params"].get("url"), "https://acme.example")
        self.assertEqual(calls["params"].get("format"), "json")
        self.assertEqual(result.get("provider"), "searxng")
        self.assertEqual(result.get("status"), "found")
        self.assertEqual(len(result.get("matches") or []), 1)
        m = result["matches"][0]
        self.assertEqual(m.get("url"), "https://reports.example.org/acme-annual-report-2025")
        self.assertEqual(m.get("title"), "Acme Corp Annual Report 2025")
        self.assertIn("registered office", (m.get("snippet") or "").lower())
        self.assertEqual(m.get("evidence_category"), "third_party_reference")
        self.assertIn("unverified", (m.get("note") or "").lower())

    def test_generic_json_provider_does_not_add_format_param(self):
        os.environ["COMPANY_VERIFY_SEARCH_PROVIDER"] = "generic_json"
        os.environ["COMPANY_VERIFY_SEARCH_ENDPOINT"] = "https://search.example.org/search"
        calls = {}

        class Resp:
            status_code = 200

            def json(self):
                return {"results": [{"title": "Acme", "url": "https://acme.example", "snippet": "x"}]}

        def fake_get(url, params=None, headers=None, timeout=None):
            calls["params"] = params
            return Resp()

        with patch.object(cv.requests, "get", side_effect=fake_get):
            result = cv._lookup_independent_evidence("Acme Corp")

        self.assertNotIn("format", calls.get("params") or {})
        self.assertEqual(calls["params"].get("q"), "Acme Corp")
        self.assertEqual(result.get("status"), "found")

    def test_searxng_malformed_json_is_unavailable(self):
        os.environ["COMPANY_VERIFY_SEARCH_PROVIDER"] = "searxng_json"
        os.environ["COMPANY_VERIFY_SEARCH_ENDPOINT"] = "https://search.example.org/search"

        class Resp:
            status_code = 200

            def json(self):
                raise ValueError("bad json")

        with patch.object(cv.requests, "get", return_value=Resp()):
            result = cv._lookup_independent_evidence("Acme Corp")

        self.assertEqual(result.get("status"), "unavailable")
        self.assertEqual(result.get("matches"), [])
        self.assertIn("invalid json", (result.get("note") or "").lower())

    def test_searxng_unsafe_endpoint_is_rejected_without_fetch(self):
        os.environ["COMPANY_VERIFY_SEARCH_PROVIDER"] = "searxng"
        os.environ["COMPANY_VERIFY_SEARCH_ENDPOINT"] = "http://127.0.0.1:8080/search"

        with patch.object(cv.requests, "get") as mock_get:
            result = cv._lookup_independent_evidence("Acme Corp")

        mock_get.assert_not_called()
        self.assertEqual(result.get("status"), "unavailable")
        self.assertEqual(result.get("matches"), [])
        self.assertIn("unsafe", (result.get("note") or "").lower())

    def test_unsafe_result_urls_are_not_returned_as_safe_sources(self):
        os.environ["COMPANY_VERIFY_SEARCH_PROVIDER"] = "searxng"
        os.environ["COMPANY_VERIFY_SEARCH_ENDPOINT"] = "https://search.example.org/search"

        class Resp:
            status_code = 200

            def json(self):
                return {
                    "results": [
                        {"title": "local", "url": "http://127.0.0.1/admin", "content": "bad"},
                        {"title": "ok", "url": "https://reports.example.org/acme-report", "content": "Acme Corp report"},
                    ]
                }

        # Real URL validation must reject unsafe result URLs.
        with patch.object(cv.requests, "get", return_value=Resp()):
            result = cv._lookup_independent_evidence("Acme Corp")

        urls = [m.get("url") for m in (result.get("matches") or [])]
        self.assertNotIn("http://127.0.0.1/admin", urls)
        self.assertIn("https://reports.example.org/acme-report", urls)

    def test_auto_falls_back_to_configured_endpoint_when_gemini_quota_unavailable(self):
        # Gemini remains primary; on quota/unavailable auto falls back to configured generic endpoint.
        os.environ["COMPANY_VERIFY_SEARCH_PROVIDER"] = "auto"
        os.environ["GEMINI_API_KEY"] = "fake-key"
        os.environ["COMPANY_VERIFY_SEARCH_ENDPOINT"] = "https://search.example.org/search"
        os.environ.pop("TAVILY_API_KEY", None)

        calls = {}

        class Resp:
            status_code = 200

            def json(self):
                return {"results": [{"title": "Acme", "url": "https://reports.example.org/acme", "content": "Acme Corp annual report"}]}

        def fake_get(url, params=None, headers=None, timeout=None):
            calls["params"] = params
            calls["url"] = url
            return Resp()

        gemini_unavailable = {
            "provider": "gemini_grounding",
            "configured": True,
            "status": "unavailable",
            "matches": [],
            "grounding_metadata": {},
            "note": "Google Search Grounding is unavailable because Gemini API quota/billing is not available right now. Independent web references were not used. Existing website checks still apply.",
        }

        with patch.object(cv, "_gemini_grounding_lookup", return_value=gemini_unavailable) as mock_gemini, \
             patch.object(cv.requests, "get", side_effect=fake_get):
            result = cv._lookup_independent_evidence("Acme Corp", "https://acme.example")

        mock_gemini.assert_called_once()
        self.assertEqual(result.get("provider"), "generic_json")
        self.assertEqual(result.get("fallback_from"), "gemini_grounding")
        self.assertEqual(result.get("status"), "found")
        self.assertTrue(result.get("matches"))
        # auto fallback uses generic_json provider shape; endpoint still queried safely.
        self.assertEqual(calls["params"].get("q"), "Acme Corp")

    def test_searxng_provider_falls_back_not_needed_when_primary_gemini_used(self):
        # Control: when explicitly configured as searxng (no Gemini auto), request includes format=json.
        os.environ["COMPANY_VERIFY_SEARCH_PROVIDER"] = "searxng"
        os.environ["COMPANY_VERIFY_SEARCH_ENDPOINT"] = "https://search.example.org/search"
        os.environ.pop("GEMINI_API_KEY", None)
        calls = {}

        class Resp:
            status_code = 200
            def json(self):
                return {"results": []}

        def fake_get(url, params=None, headers=None, timeout=None):
            calls["params"] = params
            return Resp()

        with patch.object(cv, "validate_public_url", side_effect=lambda u: u), \
             patch.object(cv.requests, "get", side_effect=fake_get):
            cv._lookup_independent_evidence("Acme Corp")

        self.assertEqual((calls.get("params") or {}).get("format"), "json")


if __name__ == "__main__":
    unittest.main()
