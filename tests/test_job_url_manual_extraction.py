
import unittest
import job_url_analyzer as j

class ManualExtractionTests(unittest.TestCase):
    def test_extracts_labeled_fields(self):
        text = '''Job Title: Data Analyst
Company: Example Analytics Ltd
Location: Remote, India
Salary: INR 8-10 LPA
Experience: 1-3 years
Skills: Python, SQL, Excel
How to Apply: apply@example.com

Description: Analyze data and build reports.'''
        d = j.extract_job_details_from_text(text)
        self.assertEqual(d['job_title'], 'Data Analyst')
        self.assertEqual(d['company_name'], 'Example Analytics Ltd')
        self.assertEqual(d['job_location'], 'Remote, India')
        self.assertEqual(d['salary'], 'INR 8-10 LPA')
        self.assertEqual(d['experience'], '1-3 years')
        self.assertIn('python', [s.lower() for s in d['skills']])
        self.assertEqual(d['application_info'], 'apply@example.com')

    def test_missing_fields_are_none(self):
        d = j.extract_job_details_from_text('Looking for help with data entry. Flexible hours.')
        self.assertIsNone(d['company_name'])
        self.assertIsNone(d['salary'])
        self.assertIsNone(d['experience'])
        # title may be first line heuristic or None; but must not invent salary/experience
        self.assertIsInstance(d['skills'], list)

    def test_salary_formats_and_multiline_do_not_leak(self):
        text = '''Job Title: Data Analyst
Company: Example Analytics Ltd
Location: Remote, India
Salary: ₹8,00,000 - ₹12,00,000 per year
Experience: 1-3 years
Skills: Python, SQL
Application Details: apply@example.com

Description:
Analyze data and build reports.
Salary should not become this paragraph.'''
        d = j.extract_job_details_from_text(text)
        self.assertEqual(d['salary'], '₹8,00,000 - ₹12,00,000 per year')
        self.assertEqual(d['company_name'], 'Example Analytics Ltd')
        self.assertEqual(d['application_info'], 'apply@example.com')
        self.assertNotIn('Analyze data', d['company_name'] or '')
        d2 = j.extract_job_details_from_text('Job Title: Dev\nCompany: X\nLocation: NY\nSalary: $80,000 - $100,000 per year\nExperience: 5 years\nSkills: Sales\nApplication: hr@x.com')
        self.assertEqual(d2['salary'], '$80,000 - $100,000 per year')
        d3 = j.extract_job_details_from_text('Job Title: Dev\nCompany: X\nLocation: BLR\nSalary: Rs. 50,000 - 70,000 per month\nExperience: 2 years\nSkills: Java\nApplication: https://x.test')
        self.assertEqual(d3['salary'], 'Rs. 50,000 - 70,000 per month')

if __name__ == '__main__':
    unittest.main()
