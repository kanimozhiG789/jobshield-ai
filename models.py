from datetime import datetime, timedelta, timezone
import hashlib
import json
import secrets

from flask_login import UserMixin
from werkzeug.security import check_password_hash, generate_password_hash

from extensions import db, login_manager


class User(UserMixin, db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(30), unique=True, nullable=False, index=True)
    email = db.Column(db.String(254), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    is_admin = db.Column(db.Boolean, default=False, nullable=False)
    created_at = db.Column(
        db.DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    analyses = db.relationship("AnalysisRecord", backref="user", lazy=True, cascade="all, delete-orphan")
    resume_matches = db.relationship("ResumeMatchRecord", backref="user", lazy=True, cascade="all, delete-orphan")
    company_verifications = db.relationship("CompanyVerification", backref="user", lazy=True, cascade="all, delete-orphan")
    job_url_analyses = db.relationship("JobUrlAnalysis", backref="user", lazy=True, cascade="all, delete-orphan")

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

    def __repr__(self):
        return f"<User {self.username}>"


class AnalysisRecord(db.Model):
    __tablename__ = "analysis_records"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    source = db.Column(db.String(20), nullable=False, default="text")  # text / ocr
    job_text = db.Column(db.Text, nullable=False)
    result = db.Column(db.String(120), nullable=False)
    score = db.Column(db.Float, nullable=False)
    warnings_count = db.Column(db.Integer, nullable=False, default=0)
    created_at = db.Column(
        db.DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    def to_dict(self):
        return {
            "id": self.id,
            "source": self.source,
            "result": self.result,
            "score": self.score,
            "warnings_count": self.warnings_count,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "preview": (self.job_text or "")[:120],
        }


class CompanyRole(db.Model):
    __tablename__ = "company_roles"

    id = db.Column(db.Integer, primary_key=True)
    company_name = db.Column(db.String(200), nullable=False)
    role_title = db.Column(db.String(200), nullable=False)
    source_type = db.Column(db.String(30), nullable=False)  # official_url / user_jd
    source_url = db.Column(db.String(500), nullable=True)
    source_domain = db.Column(db.String(255), nullable=True)
    source_label = db.Column(db.String(255), nullable=False)
    raw_jd_text = db.Column(db.Text, nullable=False)
    requirements_json = db.Column(db.Text, nullable=False, default="{}")
    created_by = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True, index=True)
    created_at = db.Column(
        db.DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    matches = db.relationship("ResumeMatchRecord", backref="company_role", lazy=True)

    def requirements(self):
        try:
            return json.loads(self.requirements_json or "{}")
        except Exception:
            return {}

    def to_dict(self):
        return {
            "id": self.id,
            "company_name": self.company_name,
            "role_title": self.role_title,
            "source_type": self.source_type,
            "source_url": self.source_url,
            "source_domain": self.source_domain,
            "source_label": self.source_label,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class ResumeMatchRecord(db.Model):
    __tablename__ = "resume_match_records"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    company_role_id = db.Column(db.Integer, db.ForeignKey("company_roles.id"), nullable=True, index=True)
    resume_filename = db.Column(db.String(255), nullable=False)
    resume_text = db.Column(db.Text, nullable=False)
    comparison_json = db.Column(db.Text, nullable=False, default="{}")
    match_percent = db.Column(db.Float, nullable=False, default=0.0)
    created_at = db.Column(
        db.DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    def comparison(self):
        try:
            return json.loads(self.comparison_json or "{}")
        except Exception:
            return {}


class CompanyVerification(db.Model):
    __tablename__ = "company_verifications"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    company_name = db.Column(db.String(200), nullable=False)
    submitted_url = db.Column(db.String(500), nullable=True)
    verification_status = db.Column(db.String(40), nullable=False)
    evidence_summary = db.Column(db.Text, nullable=False, default="")
    source_urls = db.Column(db.Text, nullable=False, default="[]")
    result_json = db.Column(db.Text, nullable=False, default="{}")
    created_at = db.Column(
        db.DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    def sources(self):
        try:
            value = json.loads(self.source_urls or "[]")
            return value if isinstance(value, list) else []
        except Exception:
            return []

    def result(self):
        try:
            value = json.loads(self.result_json or "{}")
            return value if isinstance(value, dict) else {}
        except Exception:
            return {}

    def to_dict(self):
        return {
            "id": self.id,
            "company_name": self.company_name,
            "submitted_url": self.submitted_url,
            "verification_status": self.verification_status,
            "evidence_summary": self.evidence_summary,
            "source_urls": self.sources(),
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class JobUrlAnalysis(db.Model):
    __tablename__ = "job_url_analyses"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    job_url = db.Column(db.String(1000), nullable=False)
    final_url = db.Column(db.String(1000), nullable=True)
    job_title = db.Column(db.String(300), nullable=True)
    company_name = db.Column(db.String(300), nullable=True)
    job_location = db.Column(db.String(300), nullable=True)
    salary = db.Column(db.String(300), nullable=True)
    experience = db.Column(db.String(300), nullable=True)
    skills_json = db.Column(db.Text, nullable=False, default="[]")
    application_info = db.Column(db.Text, nullable=True)
    description_text = db.Column(db.Text, nullable=False, default="")
    result = db.Column(db.String(120), nullable=False)
    score = db.Column(db.Float, nullable=False, default=0.0)
    risk_category = db.Column(db.String(40), nullable=False, default="")
    warnings_json = db.Column(db.Text, nullable=False, default="[]")
    positives_json = db.Column(db.Text, nullable=False, default="[]")
    recommendations_json = db.Column(db.Text, nullable=False, default="[]")
    explanation = db.Column(db.Text, nullable=True)
    source = db.Column(db.String(30), nullable=False, default="url")
    created_at = db.Column(
        db.DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    def _list(self, raw):
        try:
            value = json.loads(raw or "[]")
            return value if isinstance(value, list) else []
        except Exception:
            return []

    def skills(self):
        return self._list(self.skills_json)

    def warnings(self):
        return self._list(self.warnings_json)

    def positives(self):
        return self._list(self.positives_json)

    def recommendations(self):
        return self._list(self.recommendations_json)

    def to_dict(self):
        return {
            "id": self.id,
            "job_url": self.job_url,
            "final_url": self.final_url,
            "job_title": self.job_title,
            "company_name": self.company_name,
            "result": self.result,
            "score": self.score,
            "risk_category": self.risk_category,
            "source": self.source,
            "warnings_count": len(self.warnings()),
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class PasswordResetToken(db.Model):
    __tablename__ = "password_reset_tokens"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    token_hash = db.Column(db.String(64), unique=True, nullable=False, index=True)
    expires_at = db.Column(db.DateTime(timezone=True), nullable=False)
    used_at = db.Column(db.DateTime(timezone=True), nullable=True)
    created_at = db.Column(
        db.DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    user = db.relationship("User", backref=db.backref("password_reset_tokens", lazy=True))

    @staticmethod
    def hash_token(raw_token: str) -> str:
        return hashlib.sha256((raw_token or "").encode("utf-8")).hexdigest()

    @classmethod
    def create_for_user(cls, user_id: int, ttl_minutes: int = 30):
        raw_token = secrets.token_urlsafe(32)
        record = cls(
            user_id=user_id,
            token_hash=cls.hash_token(raw_token),
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=ttl_minutes),
        )
        return raw_token, record

    def is_active(self, now=None) -> bool:
        now = now or datetime.now(timezone.utc)
        expires_at = self.expires_at
        if expires_at and expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
        return self.used_at is None and expires_at >= now


@login_manager.user_loader
def load_user(user_id):
    try:
        identifier = int(user_id)
    except (TypeError, ValueError):
        return None
    return db.session.get(User, identifier)
