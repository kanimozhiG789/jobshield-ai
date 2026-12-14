import os
import unittest
from unittest.mock import patch

import requests

import company_verifier as cv
import job_url_analyzer as jua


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


SAMPLE_HTML = """<!DOCTYPE html>
<html>
<head>
    <title>Backend Engineer | Acme Careers</title>
    <meta property="og:title" content="Backend Engineer">
    <meta property="og:site_name" content="Acme Careers">
    <script type="application/ld+json">
    {
      "@context": "https://schema.org",
      "@type": "JobPosting",
      "title": "Backend Engineer",
      "hiringOrganization": {"@type": "Organization", "name": "Acme Corp"},
      "jobLocation": {
        "@type": "Place",
        "address": {
          "streetAddress": "1 Main St",
          "addressLocality": "Springfield",
          "addressRegion": "IL",
          "postalCode": "62704",
          "addressCountry": "US"
        }
      },
      "baseSalary": {
        "@type": "MonetaryAmount",
        "currency": "USD",
        "value": {"@type": "QuantitativeValue", "minValue": 90000, "maxValue": 120000, "unitText": "YEAR"}
      },
      "experienceRequirements": {"@type": "OccupationalExperienceRequirements", "monthsOfExperience": 36},
      "application": "https://acme.com/apply",
      "description": "<p>We are hiring a backend engineer.</p><p>Requirements: Python, SQL, Docker.</p>"
    }
    </script>
</head>
<body>
    <main>
        <h1>Backend Engineer</h1>
        <p>We are hiring a backend engineer.</p>
        <p>Requirements: Python, SQL, Docker.</p>
    </main>
</body>
</html>
"""

MINIMAL_HTML = """<!DOCTYPE html>
<html>
<head><title>Data Entry Clerk</title></head>
<body><main>
    <h1>Data Entry Clerk</h1>
    <p>Work from home. Contact hr@example.com. We offer flexible hours, paid training and equipment for the right candidate.</p>
</main></body>
</html>
"""

EMPTY_HTML = """<!DOCTYPE html>
<html><head><title></title></head><body><main><p> </p></main></body></html>"""


def _fixture(name):
    with open(os.path.join(os.path.dirname(__file__), "fixtures", name), "r", encoding="utf-8") as f:
        return f.read()


class ExtractionTests(unittest.TestCase):
    def test_extracts_full_job_details_from_structured_data(self):
        details = jua.extract_job_details(SAMPLE_HTML, "https://acme.com/jobs/1")

        self.assertEqual(details["job_title"], "Backend Engineer")
        self.assertEqual(details["company_name"], "Acme Corp")
        self.assertIn("Springfield", details["job_location"])
        self.assertIn("90000", details["salary"])
        self.assertIn("120000", details["salary"])
        self.assertIn("3", details["experience"])
        self.assertIn("years", details["experience"].lower())
        self.assertIn("backend engineer", details["job_description"].lower())
        self.assertEqual(details["application_info"], "https://acme.com/apply")
        self.assertTrue(any(skill.lower() == "python" for skill in details["skills"]))
        self.assertGreaterEqual(len(details["analysis_text"]), jua.MIN_ANALYSIS_TEXT)

    def test_extracts_linkedin_style_fixture(self):
        details = jua.extract_job_details(_fixture("linkedin_job.html"), "https://www.linkedin.com/jobs/view/123")
        self.assertEqual(details["job_title"], "Backend Engineer")
        self.assertEqual(details["company_name"], "Acme Corp")
        self.assertIn("Bengaluru", details["job_location"])
        self.assertTrue(any(s.lower() == "python" for s in details["skills"]))
        self.assertIn("3", details["experience"] or "")
        self.assertIn("apply", (details["application_info"] or "").lower())

    def test_extracts_indeed_style_fixture(self):
        details = jua.extract_job_details(_fixture("indeed_job.html"), "https://in.indeed.com/viewjob?jk=abc")
        self.assertEqual(details["job_title"], "Data Analyst")
        self.assertEqual(details["company_name"], "Example Inc")
        self.assertIn("Chennai", details["job_location"] or "")
        self.assertIn("8,00,000", details["salary"] or "")
        self.assertIn("2 years", (details["experience"] or "").lower())
        self.assertTrue(any(s.lower() == "sql" for s in details["skills"]))

    def test_extracts_naukri_style_fixture(self):
        details = jua.extract_job_details(_fixture("naukri_job.html"), "https://www.naukri.com/job-listings-123")
        self.assertEqual(details["job_title"], "Software Developer")
        self.assertEqual(details["company_name"], "SampleTech")
        self.assertIn("Mumbai", details["job_location"] or "")
        self.assertIn("Not Disclosed", details["salary"] or "")
        self.assertIn("1 - 3 years", details["experience"] or "")
        self.assertTrue(any(s.lower() == "java" for s in details["skills"]))

    def test_extracts_company_careers_fixture(self):
        details = jua.extract_job_details(_fixture("company_careers_job.html"), "https://careers.brightworks.example/jobs/frontend")
        self.assertEqual(details["job_title"], "Frontend Engineer")
        self.assertEqual(details["company_name"], "BrightWorks")
        self.assertIn("Remote", details["job_location"] or "")
        self.assertIn("INR", details["salary"] or "")
        self.assertIn("4+ years", details["experience"] or "")
        self.assertTrue(any(s.lower() == "react" for s in details["skills"]))
        self.assertIn("jobs@brightworks.example", details["application_info"] or "")

    def test_extracts_smartsheet_greenhouse_fixture(self):
        details = jua.extract_job_details(
            _fixture("smartsheet_greenhouse_job.html"),
            "https://job-boards.greenhouse.io/smartsheet/jobs/12345",
        )
        # title/company must be extracted independently
        self.assertEqual(details["job_title"], "Senior Software Engineer II")
        self.assertEqual(details["company_name"], "Smartsheet")
        self.assertNotEqual(details["company_name"], details["job_title"])
        # location normalized
        self.assertEqual(details["job_location"], "Bangalore, India")
        # skills should be individual readable items (no run-on blob)
        skills = details["skills"]
        self.assertTrue(any(s.lower() == "java" for s in skills))
        self.assertTrue(any(s.lower() == "python" for s in skills))
        self.assertTrue(any(s.lower() == "sql" for s in skills))
        self.assertFalse(any("Java Python SQL" in s for s in skills))
        # description should be full/readable, not only a short location fragment
        desc = details["job_description"] or ""
        self.assertIn("design, build, and maintain scalable services", desc.lower())
        self.assertIn("responsibilities", desc.lower())
        self.assertIn("requirements", desc.lower())
        self.assertGreater(len(desc), 120)
        self.assertNotEqual(desc.strip(), "Bangalore, INDIA")
        self.assertTrue((details["application_info"] or "").startswith("https://job-boards.greenhouse.io/smartsheet/jobs/12345"))

    def test_missing_fields_are_none_not_invented(self):
        details = jua.extract_job_details(MINIMAL_HTML, "https://example.com/job")

        self.assertEqual(details["job_title"], "Data Entry Clerk")
        self.assertIsNone(details["company_name"])
        self.assertIsNone(details["salary"])
        self.assertIsNone(details["job_location"])
        self.assertTrue(details["job_description"])
        self.assertGreaterEqual(len(details["analysis_text"]), jua.MIN_ANALYSIS_TEXT)

    def test_empty_page_raises_extraction_error(self):
        with self.assertRaises(jua.JobExtractionError):
            jua.extract_job_details(EMPTY_HTML, "https://example.com/job")

    def test_salary_and_experience_variants(self):
        salary = jua._salary_from_node({"currency": "INR", "value": "50000 per month"})
        self.assertIn("INR", salary)
        self.assertIn("50000", salary)

        experience = jua._experience_from_node(
            {"experienceRequirements": {"monthsOfExperience": 24}}
        )
        self.assertIn("2", experience)
        self.assertIn("years", experience.lower())


class SecurityTests(unittest.TestCase):
    def test_blocks_local_private_and_unsafe_urls(self):
        blocked = [
            "http://127.0.0.1/",
            "http://localhost/",
            "http://10.0.0.5/",
            "http://192.168.1.10/",
            "http://172.16.0.1/",
            "http://[::1]/",
            "http://169.254.169.254/latest/meta-data/",
            "http://metadata.google.internal/",
            "http://service.internal/",
            "http://example.com:8080/",
            "http://user:pass@example.com/",
            "file:///etc/passwd",
        ]
        for url in blocked:
            with self.subTest(url=url):
                with self.assertRaises((cv.UnsafeURLError, cv.VerificationError)):
                    jua.fetch_and_extract_job(url)

    def test_invalid_url_raises(self):
        with self.assertRaises((cv.VerificationError, cv.FetchError)):
            jua.fetch_and_extract_job("not a real url")

    def test_redirect_to_private_ip_is_blocked(self):
        responses = [FakeResponse(302, {"Location": "http://127.0.0.1/"})]
        with patch.object(cv, "_raw_get", side_effect=responses) as raw_get:
            with self.assertRaises(cv.UnsafeURLError):
                jua.fetch_and_extract_job("http://93.184.216.34/")
        self.assertEqual(raw_get.call_count, 1)

    def test_http_error_statuses_are_reported(self):
        for status in (403, 404, 429):
            with self.subTest(status=status):
                with patch.object(
                    cv,
                    "_raw_get",
                    return_value=FakeResponse(status, {"Content-Type": "text/html"}),
                ):
                    with self.assertRaises(cv.FetchError) as caught:
                        jua.fetch_and_extract_job("http://93.184.216.34/")
                self.assertEqual(caught.exception.status_code, status)

    def test_network_failure_is_reported(self):
        with patch.object(cv, "_raw_get", side_effect=requests.ConnectionError("boom")):
            with self.assertRaises(cv.FetchError):
                jua.fetch_and_extract_job("http://93.184.216.34/")

    def test_successful_fetch_and_extract(self):
        with patch.object(
            cv,
            "_raw_get",
            return_value=FakeResponse(
                200, {"Content-Type": "text/html"}, SAMPLE_HTML.encode("utf-8")
            ),
        ):
            details = jua.fetch_and_extract_job("http://93.184.216.34/jobs/1")

        self.assertEqual(details["final_url"], "http://93.184.216.34/jobs/1")
        self.assertEqual(details["status_code"], 200)
        self.assertEqual(details["source_domain"], "93.184.216.34")
        self.assertEqual(details["job_title"], "Backend Engineer")


if __name__ == "__main__":
    unittest.main()
