import os
import unittest

from app import app, db
from models import User, CompanyRole, ResumeMatchRecord


class ResumeAnalyzerRoleWorkflowTests(unittest.TestCase):
    def setUp(self):
        app.config["TESTING"] = True
        app.config["WTF_CSRF_ENABLED"] = False
        app.config["SECRET_KEY"] = "test-secret"
        # Isolated in-memory DB; dispose existing engine so real DB file is never touched.
        self._orig_db_uri = app.config.get("SQLALCHEMY_DATABASE_URI")
        self.ctx = app.app_context()
        self.ctx.push()
        db.session.remove()
        db.engine.dispose()
        app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///:memory:"
        db.create_all()
        self.client = app.test_client()
        self.user = User(username="tester", email="tester@example.com")
        self.user.set_password("password123")
        db.session.add(self.user)
        db.session.commit()
        with self.client.session_transaction() as sess:
            sess["_user_id"] = str(self.user.id)
            sess["_fresh"] = True

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        db.engine.dispose()
        app.config["SQLALCHEMY_DATABASE_URI"] = self._orig_db_uri
        self.ctx.pop()

    def _csrf(self):
        # app.validate_csrf_token checks session token; ensure one exists.
        with self.client.session_transaction() as sess:
            sess["_csrf_token"] = "test-csrf"
        return "test-csrf"

    def test_save_new_role_redirects_to_selected_role_and_preserves_old_roles(self):
        old = CompanyRole(
            company_name="Infosys Limited",
            role_title="GENAI Developer",
            source_type="user_jd",
            source_label="User-provided job description - unverified",
            raw_jd_text="old jd text",
            requirements_json='{"technical_skills":["python"],"soft_skills":[],"qualifications":[],"experience_requirements":["3+ years of experience"],"responsibilities":[],"extracted_evidence":{"sections_detected":[]}}',
            created_by=self.user.id,
        )
        db.session.add(old)
        db.session.commit()

        resp = self.client.post("/resume-analyzer/role", data={
            "csrf_token": self._csrf(),
            "company_name": "Acme Corp",
            "role_title": "Data Analyst",
            "source_type": "user_jd",
            "jd_text": "Role: Data Analyst\nExperience: 2+ years of experience\nTechnical Skills: SQL, Excel, Tableau\nResponsibilities: Build dashboards",
        }, follow_redirects=False)

        self.assertEqual(resp.status_code, 302)
        self.assertIn("/resume-analyzer?role_id=", resp.headers["Location"])

        roles = CompanyRole.query.order_by(CompanyRole.created_at.desc()).all()
        self.assertEqual(len(roles), 2)
        names = {(r.company_name, r.role_title) for r in roles}
        self.assertIn(("Infosys Limited", "GENAI Developer"), names)
        self.assertIn(("Acme Corp", "Data Analyst"), names)
        new_role = CompanyRole.query.filter_by(company_name="Acme Corp", role_title="Data Analyst").first()
        self.assertIsNotNone(new_role)
        self.assertIn(f"role_id={new_role.id}", resp.headers["Location"])
        req = new_role.requirements()
        self.assertIn("sql", req.get("technical_skills", []))
        self.assertNotIn("python", req.get("technical_skills", []))  # no carryover/invention

    def test_selected_role_shows_only_that_roles_requirements(self):
        role_a = CompanyRole(company_name="Infosys Limited", role_title="GENAI Developer", source_type="user_jd", source_label="User-provided job description - unverified", raw_jd_text="a", requirements_json='{"technical_skills":["python"],"soft_skills":[],"qualifications":[],"experience_requirements":["5+ years of experience"],"responsibilities":[]}', created_by=self.user.id)
        role_b = CompanyRole(company_name="Acme Corp", role_title="Data Analyst", source_type="user_jd", source_label="User-provided job description - unverified", raw_jd_text="b", requirements_json='{"technical_skills":["sql"],"soft_skills":[],"qualifications":[],"experience_requirements":["2+ years of experience"],"responsibilities":[]}', created_by=self.user.id)
        db.session.add_all([role_a, role_b])
        db.session.commit()

        resp = self.client.get(f"/resume-analyzer?role_id={role_b.id}")
        body = resp.get_data(as_text=True)
        self.assertEqual(resp.status_code, 200)
        self.assertIn("Acme Corp - Data Analyst", body)
        self.assertIn("sql", body.lower())
        # Old role's requirements should not be displayed in selected requirements block.
        self.assertNotIn("5+ years of experience", body)
        # Selected requirements block should show role B, not role A.
        self.assertIn("Selected role requirements (extracted)", body)
        self.assertIn(">sql<", body.lower())
        self.assertNotIn(">python<", body.lower())

    def test_match_uses_selected_role_id_and_stores_match_for_that_role(self):
        role_a = CompanyRole(company_name="Infosys Limited", role_title="GENAI Developer", source_type="user_jd", source_label="User-provided job description - unverified", raw_jd_text="a", requirements_json='{"technical_skills":["python"],"soft_skills":[],"qualifications":[],"experience_requirements":[],"responsibilities":[]}', created_by=self.user.id)
        role_b = CompanyRole(company_name="Acme Corp", role_title="Data Analyst", source_type="user_jd", source_label="User-provided job description - unverified", raw_jd_text="b", requirements_json='{"technical_skills":["sql"],"soft_skills":[],"qualifications":[],"experience_requirements":[],"responsibilities":[]}', created_by=self.user.id)
        db.session.add_all([role_a, role_b])
        db.session.commit()

        resume = (b"Skills: SQL Excel Tableau\nExperience: Built dashboards\n")
        # Use a minimal PDF-like? easier to use DOCX path? No, use .pdf but extract_resume_text will parse; easier to monkeypatch.
        from io import BytesIO
        from unittest.mock import patch
        with patch("app.extract_resume_text", return_value="Skills: SQL Excel Tableau. Built dashboards in Excel."):
            data = {
                "csrf_token": self._csrf(),
                "role_id": str(role_b.id),
                "resume_file": (BytesIO(b"%PDF-1.4 fake"), "resume.pdf"),
            }
            resp = self.client.post("/resume-analyzer/match", data=data, content_type="multipart/form-data", follow_redirects=False)

        self.assertEqual(resp.status_code, 302)
        self.assertIn(f"role_id={role_b.id}", resp.headers["Location"])
        rec = ResumeMatchRecord.query.one()
        self.assertEqual(rec.company_role_id, role_b.id)
        comparison = rec.comparison()
        self.assertEqual(comparison["source"]["company_name"], "Acme Corp")
        self.assertEqual(comparison["source"]["role_title"], "Data Analyst")
        matched = [i["item"] for i in comparison["matched"]["technical_skills"]]
        self.assertIn("sql", matched)
        self.assertNotIn("python", matched)

    def test_stale_match_not_shown_for_different_selected_role(self):
        role_a = CompanyRole(company_name="Infosys Limited", role_title="GENAI Developer", source_type="user_jd", source_label="User-provided job description - unverified", raw_jd_text="a", requirements_json='{"technical_skills":["python"],"soft_skills":[],"qualifications":[],"experience_requirements":[],"responsibilities":[]}', created_by=self.user.id)
        role_b = CompanyRole(company_name="Acme Corp", role_title="Data Analyst", source_type="user_jd", source_label="User-provided job description - unverified", raw_jd_text="b", requirements_json='{"technical_skills":["sql"],"soft_skills":[],"qualifications":[],"experience_requirements":[],"responsibilities":[]}', created_by=self.user.id)
        db.session.add_all([role_a, role_b])
        db.session.commit()
        rec = ResumeMatchRecord(user_id=self.user.id, company_role_id=role_a.id, resume_filename="r.pdf", resume_text="x", comparison_json='{"source":{"company_name":"Infosys Limited","role_title":"GENAI Developer","source_type":"user_jd"},"requirements":{"technical_skills":["python"],"soft_skills":[],"qualifications":[],"experience_requirements":[]},"matched":{"technical_skills":[{"item":"python"}],"soft_skills":[],"qualifications":[],"experience":[]},"missing":{"technical_skills":[],"soft_skills":[],"qualifications":[],"experience":[]},"partial":{"technical_skills":[],"soft_skills":[],"qualifications":[],"experience":[]},"score_breakdown":{"technical":50,"soft":0,"qualifications":0,"experience":0},"overall_match_percent":100,"score_available":true,"score_reliable":true,"category_status":{"technical":"scored","soft":"excluded_no_requirements_extracted","qualifications":"excluded_no_requirements_extracted","experience":"excluded_no_requirements_extracted"},"suggestions":["ok"],"disclaimer":"d"}', match_percent=100.0)
        db.session.add(rec)
        db.session.commit()

        resp = self.client.get(f"/resume-analyzer?role_id={role_b.id}&match_id={rec.id}")
        body = resp.get_data(as_text=True)
        self.assertEqual(resp.status_code, 200)
        self.assertIn("Acme Corp - Data Analyst", body)
        self.assertNotIn("3) Match Results", body)  # stale comparison hidden


if __name__ == "__main__":
    unittest.main()
