import os
import sys
import types
import unittest
from unittest.mock import patch

import company_verifier as cv


class _FakeWeb:
    def __init__(self, uri, title):
        self.uri = uri
        self.title = title


class _FakeChunk:
    def __init__(self, uri, title):
        self.web = _FakeWeb(uri, title)


class _FakeSupportSegment:
    def __init__(self, text):
        self.text = text


class _FakeSupport:
    def __init__(self, text, indices):
        self.segment = _FakeSupportSegment(text)
        self.grounding_chunk_indices = indices


class _FakeGroundingMetadata:
    def __init__(self):
        self.web_search_queries = ["Acme Corp official website"]
        self.grounding_chunks = [
            _FakeChunk("https://acme.example/", "Acme Corp Official Site"),
            _FakeChunk("https://maps.example/someplace", "Directory listing"),
        ]
        self.grounding_supports = [
            _FakeSupport("Acme Corp is based in Springfield.", [0])
        ]


class _FakeCandidate:
    def __init__(self):
        self.grounding_metadata = _FakeGroundingMetadata()


class _FakeResponse:
    text = "Official website: https://acme.example/. Address/location reference: 123 Main St, Springfield. Careers page: https://acme.example/careers. Notes: public sources only."
    candidates = [_FakeCandidate()]


class _FakeModels:
    def __init__(self, record):
        self.record = record

    def generate_content(self, model, contents, config):
        self.record["model"] = model
        self.record["contents"] = contents
        self.record["config"] = config
        return _FakeResponse()


class _FakeClient:
    def __init__(self, api_key, record):
        self.api_key = api_key
        self.models = _FakeModels(record)


def _install_fake_genai(record):
    google_mod = types.ModuleType("google")
    genai_mod = types.ModuleType("google.genai")
    genai_types_mod = types.ModuleType("google.genai.types")

    class GoogleSearch:
        def __init__(self, **kwargs):
            self.kwargs = kwargs

    class Tool:
        def __init__(self, google_search=None):
            self.google_search = google_search

    class GenerateContentConfig:
        def __init__(self, **kwargs):
            self.kwargs = kwargs

    genai_types_mod.GoogleSearch = GoogleSearch
    genai_types_mod.Tool = Tool
    genai_types_mod.GenerateContentConfig = GenerateContentConfig
    genai_mod.types = genai_types_mod
    genai_mod.Client = lambda api_key: _FakeClient(api_key, record)
    google_mod.genai = genai_mod

    old_google = sys.modules.get("google")
    old_genai = sys.modules.get("google.genai")
    old_types = sys.modules.get("google.genai.types")
    sys.modules["google"] = google_mod
    sys.modules["google.genai"] = genai_mod
    sys.modules["google.genai.types"] = genai_types_mod

    def cleanup():
        if old_google is None:
            sys.modules.pop("google", None)
        else:
            sys.modules["google"] = old_google
        if old_genai is None:
            sys.modules.pop("google.genai", None)
        else:
            sys.modules["google.genai"] = old_genai
        if old_types is None:
            sys.modules.pop("google.genai.types", None)
        else:
            sys.modules["google.genai.types"] = old_types

    return cleanup


class GeminiGroundingLookupTests(unittest.TestCase):
    def setUp(self):
        self._old_env = {k: os.environ.get(k) for k in (
            "COMPANY_VERIFY_SEARCH_PROVIDER", "GEMINI_API_KEY", "GEMINI_MODEL", "GEMINI_GROUNDING_MODEL"
        )}
        os.environ["COMPANY_VERIFY_SEARCH_PROVIDER"] = "gemini_grounding"
        os.environ["GEMINI_API_KEY"] = "test-gemini-key"
        os.environ["GEMINI_MODEL"] = "gemini-test-model"
        os.environ.pop("GEMINI_GROUNDING_MODEL", None)

    def tearDown(self):
        for k, v in self._old_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def test_gemini_grounding_returns_source_urls_and_metadata(self):
        record = {}
        cleanup = _install_fake_genai(record)
        self.addCleanup(cleanup)

        result = cv._lookup_independent_evidence("Acme Corp", "https://acme.example")

        self.assertEqual(result.get("provider"), "gemini_grounding")
        self.assertEqual(result.get("status"), "found")
        self.assertTrue(result.get("configured"))
        self.assertEqual(record.get("model"), "gemini-test-model")
        # tool configured
        config = record["config"]
        self.assertTrue(config.kwargs["tools"])
        self.assertIsNotNone(config.kwargs["tools"][0].google_search)

        matches = result.get("matches") or []
        urls = [m.get("url") for m in matches]
        self.assertIn("https://acme.example/", urls)
        self.assertIn("https://maps.example/someplace", urls)
        # every real source match is third-party ref, not verified
        source_matches = [m for m in matches if m.get("source_metadata", {}).get("origin") == "google_search_grounding_chunk"]
        self.assertTrue(source_matches)
        for m in source_matches:
            self.assertEqual(m.get("confidence"), "low")
            self.assertEqual(m.get("evidence_category"), "third_party_reference")
            self.assertIn("not verified", (m.get("note") or "").lower())

        # AI summary present but marked unverified
        summaries = [m for m in matches if m.get("evidence_category") == "ai_grounded_summary"]
        self.assertEqual(len(summaries), 1)
        self.assertIn("unverified", (summaries[0].get("note") or "").lower())

        gm = result.get("grounding_metadata") or {}
        self.assertEqual(gm.get("web_search_queries"), ["Acme Corp official website"])
        self.assertEqual(len(gm.get("grounding_chunks") or []), 2)
        self.assertTrue(gm.get("grounding_supports"))

    def test_gemini_grounding_unsafe_source_urls_are_not_trusted(self):
        record = {}

        class BadResponse(_FakeResponse):
            text = "Official website: http://127.0.0.1/"
            candidates = [_FakeCandidate()]

        class BadCandidate(_FakeCandidate):
            def __init__(self):
                self.grounding_metadata = types.SimpleNamespace(
                    web_search_queries=["x"],
                    grounding_chunks=[_FakeChunk("http://127.0.0.1/", "local"), _FakeChunk("javascript:alert(1)", "bad")],
                    grounding_supports=[],
                )

        class BadResp:
            text = "Address/location reference: 127.0.0.1"
            candidates = [BadCandidate()]

        cleanup = _install_fake_genai(record)
        self.addCleanup(cleanup)
        # monkeypatch fake models to return bad response
        from google import genai
        real_client = genai.Client

        class BadModels:
            def generate_content(self, model, contents, config):
                return BadResp()

        class BadClient:
            def __init__(self, api_key):
                self.api_key = api_key
                self.models = BadModels()

        genai.Client = BadClient
        self.addCleanup(lambda: setattr(genai, "Client", real_client))

        result = cv._lookup_independent_evidence("Acme Corp", "https://acme.example")
        matches = result.get("matches") or []
        source_urls = [m.get("url") for m in matches if m.get("url")]
        self.assertNotIn("http://127.0.0.1/", source_urls)
        self.assertNotIn("javascript:alert(1)", source_urls)
        # no grounded safe sources => but summary may exist; still not verified and must not create address evidence
        for m in matches:
            self.assertNotEqual(m.get("evidence_category"), "official_confirmed")

    def test_gemini_grounding_does_not_create_verified_location_or_status(self):
        record = {}
        cleanup = _install_fake_genai(record)
        self.addCleanup(cleanup)

        def fake_fetch(url, timeout=None):
            raise cv.FetchError("The website denied access (HTTP 403).", status_code=403)

        with patch.object(cv, "validate_public_url", side_effect=lambda url: url):
            result = cv.verify_company("Acme Corp", "https://acme.example", fetch_func=fake_fetch)

        self.assertNotEqual(result.get("status"), cv.STATUS_VERIFIED)
        ie = result.get("independent_evidence") or {}
        self.assertEqual(ie.get("status"), "found")
        # Third-party grounding must not become evidence-backed location
        loc = cv.build_location_reference(result)
        self.assertFalse(loc.get("available"))

    def test_gemini_provider_unavailable_falls_back_cleanly(self):
        os.environ["GEMINI_API_KEY"] = "test-gemini-key"
        # Ensure no real Tavily fallback is used in this Gemini-unavailable test.
        os.environ.pop("TAVILY_API_KEY", None)
        os.environ.pop("COMPANY_VERIFY_SEARCH_ENDPOINT", None)
        # install fake module that raises
        google_mod = types.ModuleType("google")
        genai_mod = types.ModuleType("google.genai")
        genai_types_mod = types.ModuleType("google.genai.types")

        class GoogleSearch:
            pass

        class Tool:
            def __init__(self, google_search=None):
                self.google_search = google_search

        class GenerateContentConfig:
            def __init__(self, **kwargs):
                self.kwargs = kwargs

        genai_types_mod.GoogleSearch = GoogleSearch
        genai_types_mod.Tool = Tool
        genai_types_mod.GenerateContentConfig = GenerateContentConfig
        genai_mod.types = genai_types_mod

        class BadModels:
            def generate_content(self, **kwargs):
                raise RuntimeError("network down")

        class BadClient:
            def __init__(self, api_key):
                self.models = BadModels()

        genai_mod.Client = BadClient
        google_mod.genai = genai_mod
        old = {k: sys.modules.get(k) for k in ("google", "google.genai", "google.genai.types")}
        sys.modules["google"] = google_mod
        sys.modules["google.genai"] = genai_mod
        sys.modules["google.genai.types"] = genai_types_mod
        try:
            result = cv._lookup_independent_evidence("Acme Corp", "https://acme.example")
        finally:
            for k, v in old.items():
                if v is None:
                    sys.modules.pop(k, None)
                else:
                    sys.modules[k] = v

        self.assertEqual(result.get("status"), "unavailable")
        self.assertEqual(result.get("matches"), [])
        self.assertIn("unavailable", (result.get("note") or "").lower())

    def test_gemini_quota_error_is_handled_gracefully_without_retry(self):
        os.environ["GEMINI_API_KEY"] = "test-gemini-key"
        # Ensure no real Tavily fallback is used in this Gemini-quota test.
        os.environ.pop("TAVILY_API_KEY", None)
        os.environ.pop("COMPANY_VERIFY_SEARCH_ENDPOINT", None)
        google_mod = types.ModuleType("google")
        genai_mod = types.ModuleType("google.genai")
        genai_types_mod = types.ModuleType("google.genai.types")

        class GoogleSearch:
            pass

        class Tool:
            def __init__(self, google_search=None):
                self.google_search = google_search

        class GenerateContentConfig:
            def __init__(self, **kwargs):
                self.kwargs = kwargs

        class HttpRetryOptions:
            def __init__(self, attempts=None):
                self.attempts = attempts

        class HttpOptions:
            def __init__(self, retry_options=None):
                self.retry_options = retry_options

        genai_types_mod.GoogleSearch = GoogleSearch
        genai_types_mod.Tool = Tool
        genai_types_mod.GenerateContentConfig = GenerateContentConfig
        genai_types_mod.HttpRetryOptions = HttpRetryOptions
        genai_types_mod.HttpOptions = HttpOptions
        genai_mod.types = genai_types_mod

        calls = {"count": 0, "http_options": None, "attempts": None}

        class QuotaError(Exception):
            status_code = 429
            def __str__(self):
                return "429 RESOURCE_EXHAUSTED. You exceeded your current quota"

        class BadModels:
            def generate_content(self, **kwargs):
                calls["count"] += 1
                raise QuotaError()

        class BadClient:
            def __init__(self, api_key, http_options=None):
                self.api_key = api_key
                self.models = BadModels()
                calls["http_options"] = http_options
                calls["attempts"] = getattr(getattr(http_options, "retry_options", None), "attempts", None)

        genai_mod.Client = BadClient
        google_mod.genai = genai_mod
        old = {k: sys.modules.get(k) for k in ("google", "google.genai", "google.genai.types")}
        sys.modules["google"] = google_mod
        sys.modules["google.genai"] = genai_mod
        sys.modules["google.genai.types"] = genai_types_mod
        try:
            result = cv._lookup_independent_evidence("Acme Corp", "https://acme.example")
        finally:
            for k, v in old.items():
                if v is None:
                    sys.modules.pop(k, None)
                else:
                    sys.modules[k] = v

        self.assertEqual(calls["count"], 1)
        self.assertEqual(calls["attempts"], 1)
        self.assertEqual(result.get("status"), "unavailable")
        self.assertEqual(result.get("matches"), [])
        self.assertIn("quota/billing", (result.get("note") or "").lower())
        self.assertIn("not used", (result.get("note") or "").lower())
        self.assertEqual(result.get("error_type"), "QuotaError")


if __name__ == "__main__":
    unittest.main()
