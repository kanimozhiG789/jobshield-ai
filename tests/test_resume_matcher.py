import unittest

from resume_matcher import compare_requirements, extract_experience, extract_requirements_from_jd


class ResumeMatcherTests(unittest.TestCase):
    def test_extracts_complete_experience_requirement_without_truncation(self):
        jd = """
        Role: AI Engineer
        Experience: 3-5 years of relevant professional experience, as specified in the Infosys listing for AI/ML roles.
        Technical Skills: Python, Machine Learning
        """
        req = extract_requirements_from_jd(jd)
        self.assertTrue(req["experience_requirements"])
        exp = req["experience_requirements"][0]
        self.assertIn("3-5 years of relevant professional experience", exp)
        self.assertIn("Infosys listing for AI/ML roles", exp)
        self.assertTrue(exp.lower().endswith("ai/ml roles.") or "ai/ml roles" in exp.lower())
        self.assertFalse(exp.lower().endswith("listi"))

    def test_experience_matched_from_resume_date_ranges(self):
        requirements = {"technical_skills": [], "soft_skills": [], "qualifications": [], "experience_requirements": ["3+ years of experience"]}
        resume = """
        Software Engineer
        Work Experience
        ABC Corp - Jan 2021 - Jan 2024
        - Built ML pipelines in Python
        """
        result = compare_requirements(requirements, resume)
        self.assertEqual(len(result["matched"]["experience"]), 1)
        self.assertEqual(result["missing"]["experience"], [])
        evidence = result["matched"]["experience"][0]["evidence"].lower()
        self.assertTrue("year" in evidence)
        self.assertTrue("2021" in evidence or "estimated" in evidence)

    def test_missing_experience_is_reported_clearly(self):
        requirements = {"technical_skills": [], "soft_skills": [], "qualifications": [], "experience_requirements": ["5+ years of professional experience"]}
        resume = """
        Data Analyst
        Skills: Python, SQL
        Projects
        - Built a dashboard
        """
        result = compare_requirements(requirements, resume)
        self.assertEqual(result["matched"]["experience"], [])
        self.assertEqual(len(result["missing"]["experience"]), 1)
        self.assertIn("No explicit work-experience dates", result["missing"]["experience"][0]["evidence"])

    def test_deep_learning_detected_only_when_present(self):
        jd = "Technical Skills: Python, Deep Learning, NLP"
        req = extract_requirements_from_jd(jd)
        self.assertIn("deep learning", req["technical_skills"])

        resume_with = "Skills: Python, Deep Learning, PyTorch"
        result_with = compare_requirements(req, resume_with)
        matched = [i["item"] for i in result_with["matched"]["technical_skills"]]
        self.assertIn("deep learning", matched)

        resume_without = "Skills: Python, Machine Learning, pandas"
        result_without = compare_requirements(req, resume_without)
        missing = [i["item"] for i in result_without["missing"]["technical_skills"]]
        matched_without = [i["item"] for i in result_without["matched"]["technical_skills"]]
        self.assertIn("deep learning", missing)
        self.assertNotIn("deep learning", matched_without)

    def test_no_fabricated_skills_or_experience(self):
        requirements = {
            "technical_skills": ["python", "docker"],
            "soft_skills": [],
            "qualifications": ["B.Tech"],
            "experience_requirements": ["2+ years of experience"],
        }
        resume = "Education: B.Tech in Computer Science\nSkills: Python"
        result = compare_requirements(requirements, resume)
        matched_tech = [i["item"] for i in result["matched"]["technical_skills"]]
        missing_tech = [i["item"] for i in result["missing"]["technical_skills"]]
        self.assertIn("python", matched_tech)
        self.assertIn("docker", missing_tech)
        self.assertNotIn("docker", matched_tech)
        self.assertEqual(result["matched"]["experience"], [])
        self.assertEqual(len(result["missing"]["experience"]), 1)


if __name__ == "__main__":
    unittest.main()
