import unittest
import company_verifier as cv

class AddressExtractionRegressionTests(unittest.TestCase):
    def test_registered_and_corporate_offices_extracted_separately(self):
        html = b"""<html><head><title>Example Corp - Official Site</title></head>
        <body>
          <h1>Example Corp</h1>
          <p>Registered Office: 10 Example Road, Mumbai 400001, India</p>
          <p>Corporate Office: 20 Business Park, Bengaluru 560103, India</p>
          <p>Products: Example Cloud Suite</p>
        </body></html>"""
        page = {"url":"https://www.example.com/contact","status_code":200,"html":html,"content_type":"text/html","checked_at":"2026-01-01T00:00:00+00:00"}
        info = cv.parse_page(page)
        addrs = info.get("contact_details",{}).get("addresses",[])
        self.assertEqual(len(addrs), 2)
        types = [a.get("office_type") for a in addrs]
        self.assertIn("Registered Office", types)
        self.assertIn("Corporate Office", types)
        self.assertTrue(all(a.get("sources")==["https://www.example.com/contact"] for a in addrs))
        self.assertTrue(all(a.get("evidence_text") for a in addrs))
        # no invented address
        self.assertFalse(any("Delhi" in a.get("value","") for a in addrs))

    def test_location_reference_uses_validated_maps_helper_and_preserves_categories(self):
        result = {
            "contact_details": {"emails": [], "phones": [], "addresses": [
                {"value": "10 Example Road, Mumbai 400001, India", "sources": ["https://www.example.com/contact"], "office_type": "Registered Office", "evidence_text": "Registered Office: 10 Example Road, Mumbai 400001, India", "verification": "unverified"},
                {"value": "20 Business Park, Bengaluru 560103, India", "sources": ["https://www.example.com/contact"], "office_type": "Corporate Office", "evidence_text": "Corporate Office: 20 Business Park, Bengaluru 560103, India", "verification": "unverified"},
            ]},
            "checks": [{"label":"Company address","result":"found","source":"https://www.example.com/contact"}],
            "contact_info": {"addresses":["10 Example Road, Mumbai 400001, India","20 Business Park, Bengaluru 560103, India"],"emails":[],"phones":[]}
        }
        loc = cv.build_location_reference(result)
        self.assertTrue(loc["available"])
        self.assertEqual(len(loc["locations"]), 2)
        self.assertEqual(loc["locations"][0]["office_type"], "Registered Office")
        self.assertEqual(loc["locations"][1]["office_type"], "Corporate Office")
        for l in loc["locations"]:
            self.assertTrue(l["maps_url"].startswith("https://www.google.com/maps/search/?api=1&query="))
            self.assertTrue(l["preview_url"].startswith("https://www.google.com/maps?"))
            self.assertEqual(l["source"], "https://www.example.com/contact")
        # helper rejects unsafe/placeholder
        self.assertIsNone(cv.build_google_maps_search_url("N/A"))
        self.assertIsNone(cv.build_google_maps_search_url(""))

if __name__ == "__main__":
    unittest.main()
